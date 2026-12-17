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

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"github.com/thomsonreuters/stamp/pkg/intoto"
)

const (
	// DefaultS3Timeout bounds one Get or Put, retries included.
	DefaultS3Timeout = 30 * time.Second

	// conditionalWriteAttempts is how often Put tries again when S3 reports a
	// conflicting concurrent conditional write.
	conditionalWriteAttempts = 3

	httpStatusConflict           = 409
	httpStatusPreconditionFailed = 412
)

// S3Config configures an S3Store. The store has no credential settings: it
// uses the default AWS credential chain (see LoadAWSConfig).
type S3Config struct {
	// Bucket is the bucket name. Required.
	Bucket string

	// Region is the bucket's region. Empty falls back to the AWS default chain.
	Region string

	// Prefix is an optional key prefix inside the bucket.
	Prefix string

	// Endpoint overrides the S3 endpoint, for S3-compatible stores such as MinIO.
	Endpoint string

	// UsePathStyle selects path-style addressing, which most S3-compatible stores need.
	UsePathStyle bool

	// Limits bound what Get and Put accept. Zero fields take the defaults.
	Limits Limits

	// Parallelism is how many objects Get reads at once. Zero takes the default.
	Parallelism int

	// Timeout bounds one Get or Put. Zero takes DefaultS3Timeout.
	Timeout time.Duration

	// Observer receives metrics events. Nil discards them.
	Observer Observer
}

// S3Store is a Store backed by an S3 bucket. Objects use the layout described
// in the package documentation.
type S3Store struct {
	client      S3API
	bucket      string
	prefix      string
	limits      Limits
	parallelism int
	timeout     time.Duration
	observer    Observer
}

var _ Store = (*S3Store)(nil)

// NewS3Store returns a store that uses client. Tests pass a fake client;
// OpenS3Store builds a real one.
func NewS3Store(client S3API, cfg S3Config) (*S3Store, error) {
	if client == nil {
		return nil, errors.New("s3 client is required")
	}
	if cfg.Bucket == "" {
		return nil, errors.New("s3 bucket is required")
	}
	if err := ValidatePrefix(cfg.Prefix); err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = DefaultS3Timeout
	}
	return &S3Store{
		client:      client,
		bucket:      cfg.Bucket,
		prefix:      cfg.Prefix,
		limits:      cfg.Limits.WithDefaults(),
		parallelism: cfg.Parallelism,
		timeout:     timeout,
		observer:    observerOrNop(cfg.Observer),
	}, nil
}

// OpenS3Store loads AWS configuration from the default credential chain and
// returns a store using it.
func OpenS3Store(ctx context.Context, cfg S3Config) (*S3Store, error) {
	awsCfg, err := LoadAWSConfig(ctx, cfg.Region)
	if err != nil {
		return nil, err
	}
	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if cfg.Endpoint != "" {
			o.BaseEndpoint = aws.String(cfg.Endpoint)
		}
		o.UsePathStyle = cfg.UsePathStyle
	})
	return NewS3Store(client, cfg)
}

// objectKey returns the S3 key for an object name.
func (s *S3Store) objectKey(name string) string {
	return JoinPrefix(s.prefix, name)
}

// location returns the s3:// URL of an S3 key.
func (s *S3Store) location(key string) string {
	return "s3://" + s.bucket + "/" + key
}

// Get returns every verified bundle stored under the subject digest.
func (s *S3Store) Get(ctx context.Context, algorithm, value string) ([][]byte, error) {
	start := time.Now()
	res, err := s.get(ctx, algorithm, value)
	reportGet(s.observer, start, res, err)
	return res.bundles, err
}

func (s *S3Store) get(ctx context.Context, algorithm, value string) (getResult, error) {
	key, err := NewKey(algorithm, value)
	if err != nil {
		return getResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	prefix := s.objectKey(key.Prefix())
	listing, err := s.list(ctx, prefix)
	if err != nil {
		return getResult{key: key}, err
	}

	bundles, dropped, err := collectBundles(ctx, prefix, listing, s.limits, s.parallelism, s.observer, s.read)
	return getResult{key: key, bundles: bundles, dropped: dropped}, err
}

// list returns every object under prefix and reports the listing.
func (s *S3Store) list(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	start := time.Now()
	listing, pages, err := s.listPages(ctx, prefix)
	s.observer.ObserveList(ListEvent{Duration: time.Since(start), Pages: pages, Objects: len(listing), Err: err})
	return listing, err
}

// listPages pages through a prefix. It stops as soon as the object limit is
// passed, so junk under one digest cannot make the store page through an
// unbounded listing. It also returns how many list calls it made.
func (s *S3Store) listPages(ctx context.Context, prefix string) ([]ObjectInfo, int, error) {
	var (
		listing []ObjectInfo
		token   *string
		pages   int
	)
	for {
		page, err := s.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(s.bucket),
			Prefix:            aws.String(prefix),
			ContinuationToken: token,
		})
		pages++
		if err != nil {
			return nil, pages, fmt.Errorf("list %s: %w", s.location(prefix), err)
		}
		for _, obj := range page.Contents {
			listing = append(listing, ObjectInfo{Name: aws.ToString(obj.Key), Size: aws.ToInt64(obj.Size)})
		}
		if len(listing) > s.limits.MaxObjects || !aws.ToBool(page.IsTruncated) {
			return listing, pages, nil
		}
		token = page.NextContinuationToken
		if token == nil {
			return nil, pages, fmt.Errorf("list %s: truncated page without a continuation token", s.location(prefix))
		}
	}
}

// read fetches one object, refusing anything over the size limit.
func (s *S3Store) read(ctx context.Context, info ObjectInfo) ([]byte, error) {
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(info.Name),
	})
	if err != nil {
		return nil, err
	}
	defer func() { _ = out.Body.Close() }()

	// Read one byte past the limit so an object that grew after listing is caught.
	data, err := io.ReadAll(io.LimitReader(out.Body, s.limits.MaxObjectSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > s.limits.MaxObjectSize {
		return nil, fmt.Errorf("%w: %s", ErrObjectTooLarge, info.Name)
	}
	return data, nil
}

// Put writes the bundle under every usable subject digest with a conditional
// write, so an existing object is never replaced. Writes to several subject
// prefixes are not atomic; each is idempotent, so running Put again repairs a
// partial write.
func (s *S3Store) Put(ctx context.Context, bundle []byte, subjects []intoto.Subject, opts ...PutOption) (*PutResult, error) {
	keys, err := CheckPut(bundle, subjects, s.limits)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	sum := sha256.Sum256(bundle)
	digest := BundleDigest(bundle)
	checksum := base64.StdEncoding.EncodeToString(sum[:])
	metadata, dropped := objectMetadata(PutMetadata(opts...))

	result := &PutResult{Objects: make([]PutObject, 0, len(keys)), DroppedHints: dropped}
	for i, key := range keys {
		s3Key := s.objectKey(key.ObjectName(digest))
		writeStart := time.Now()
		written, putErr := s.putIfAbsent(ctx, s3Key, bundle, checksum, metadata)
		s.observer.ObserveWrite(WriteEvent{
			Key: key, Duration: time.Since(writeStart), Outcome: writeOutcome(written.existed, putErr),
			Attempts: written.attempts, Err: putErr, HintsDropped: droppedOnce(i, dropped),
		})
		if putErr != nil {
			return nil, fmt.Errorf("write %s: %w", key, putErr)
		}
		id := written.etag
		if id == "" {
			id = digest
		}
		result.Objects = append(result.Objects, PutObject{
			Key:      key,
			Location: s.location(s3Key),
			ID:       id,
			Existed:  written.existed,
		})
	}
	result.Timestamp = time.Now()
	return result, nil
}

// putOutcome is how one conditional write ended.
type putOutcome struct {
	etag     string
	existed  bool
	attempts int
}

// putIfAbsent writes data to key with If-None-Match: *. A 412 means the
// object is already stored, which is success. A 409 means a concurrent
// conditional write is in flight, so it tries again.
func (s *S3Store) putIfAbsent(
	ctx context.Context, key string, data []byte, checksum string, metadata map[string]string,
) (putOutcome, error) {
	for attempt := 1; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return putOutcome{attempts: attempt - 1}, err
		}
		out, err := s.client.PutObject(ctx, &s3.PutObjectInput{
			Bucket:         aws.String(s.bucket),
			Key:            aws.String(key),
			Body:           bytes.NewReader(data),
			ContentType:    aws.String(ContentType),
			ChecksumSHA256: aws.String(checksum),
			IfNoneMatch:    aws.String("*"),
			Metadata:       metadata,
		})
		switch {
		case err == nil:
			return putOutcome{etag: strings.Trim(aws.ToString(out.ETag), `"`), attempts: attempt}, nil
		case hasStatus(err, httpStatusPreconditionFailed) || hasErrorCode(err, "PreconditionFailed"):
			return putOutcome{existed: true, attempts: attempt}, nil
		case (hasStatus(err, httpStatusConflict) || hasErrorCode(err, "ConditionalRequestConflict")) &&
			attempt < conditionalWriteAttempts:
			continue
		default:
			return putOutcome{attempts: attempt}, err
		}
	}
}

// HealthCheck verifies the bucket exists and the caller can reach it.
func (s *S3Store) HealthCheck(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	if _, err := s.client.HeadBucket(ctx, &s3.HeadBucketInput{Bucket: aws.String(s.bucket)}); err != nil {
		return fmt.Errorf("head bucket %s: %w", s.bucket, err)
	}
	return nil
}

// hasStatus reports whether err carries the given HTTP status code.
func hasStatus(err error, status int) bool {
	var withStatus interface{ HTTPStatusCode() int }
	return errors.As(err, &withStatus) && withStatus.HTTPStatusCode() == status
}

// hasErrorCode reports whether err is an S3 API error with the given code.
func hasErrorCode(err error, code string) bool {
	var apiErr smithy.APIError
	return errors.As(err, &apiErr) && apiErr.ErrorCode() == code
}

// maxObjectMetadataBytes is S3's limit for user-defined metadata, counted as the
// keys and values together.
const maxObjectMetadataBytes = 2048

var metadataKeyPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)

// droppedOnce is how many dropped hints the event of the i-th key reports:
// all of them on the first, so a multi-key Put counts each hint once.
func droppedOnce(i int, dropped []DroppedHint) int {
	if i == 0 {
		return len(dropped)
	}
	return 0
}

// objectMetadata keeps the hints S3 can store as user-defined metadata. They
// travel as HTTP headers, so a key must be a plain lowercase token and a value
// printable ASCII with no line breaks, which also closes off header injection.
// An entry that does not fit is dropped, not an error: a hint must never make
// a write fail. What was dropped is returned, so the caller can report it. The
// result is deterministic: entries are taken in key order.
func objectMetadata(in map[string]string) (map[string]string, []DroppedHint) {
	if len(in) == 0 {
		return nil, nil
	}

	keys := make([]string, 0, len(in))
	for key := range in {
		keys = append(keys, key)
	}
	slices.Sort(keys)

	kept := make(map[string]string, len(in))
	var dropped []DroppedHint
	size := 0
	for _, key := range keys {
		value := strings.TrimSpace(in[key])
		switch {
		case !metadataKeyPattern.MatchString(key):
			dropped = append(dropped, DroppedHint{Key: key, Reason: HintDroppedInvalidKey})
		case value == "":
			dropped = append(dropped, DroppedHint{Key: key, Reason: HintDroppedEmpty})
		case !isPrintableASCII(value):
			dropped = append(dropped, DroppedHint{Key: key, Reason: HintDroppedNotASCII})
		case size+len(key)+len(value) > maxObjectMetadataBytes:
			dropped = append(dropped, DroppedHint{Key: key, Reason: HintDroppedTooLarge})
		default:
			size += len(key) + len(value)
			kept[key] = value
		}
	}
	if len(kept) == 0 {
		kept = nil
	}
	return kept, dropped
}

func isPrintableASCII(s string) bool {
	for _, r := range s {
		if r < ' ' || r > '~' {
			return false
		}
	}
	return true
}
