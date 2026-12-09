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

package s3

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/thomsonreuters/stamp/pkg/destination"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/store"
)

const (
	commitSHA = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	treeSHA   = "7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e"
	imageSHA  = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
)

func validConfig() map[string]any {
	return map[string]any{"bucket": "attestations"}
}

func attestation(bundle string, digests ...map[string]string) *destination.Attestation {
	subjects := make([]intoto.Subject, 0, len(digests))
	for i, d := range digests {
		subjects = append(subjects, intoto.Subject{Name: fmt.Sprintf("subject-%d", i), Digest: d})
	}
	return &destination.Attestation{
		ID:         "att-1",
		AttestorID: "git",
		Bundle:     []byte(bundle),
		Subjects:   subjects,
	}
}

func fileBacked(t *testing.T) (*Destination, *store.FileStore) {
	t.Helper()
	fs, err := store.NewFileStore(store.FileConfig{Root: t.TempDir()})
	require.NoError(t, err)
	d := New(WithStore(fs))
	require.NoError(t, d.Configure(validConfig()))
	return d, fs
}

// stubStore is a store.Store with scripted results.
type stubStore struct {
	mu       sync.Mutex
	putErrs  []error // consumed one per Put call; nil entry means success
	puts     int
	healthFn func() error
}

func (s *stubStore) Get(context.Context, string, string) ([][]byte, error) { return nil, nil }

func (s *stubStore) Put(_ context.Context, bundle []byte, subjects []intoto.Subject) (*store.PutResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	call := s.puts
	s.puts++
	if call < len(s.putErrs) && s.putErrs[call] != nil {
		return nil, s.putErrs[call]
	}
	keys, err := store.KeysFromSubjects(subjects)
	if err != nil {
		return nil, err
	}
	res := &store.PutResult{Timestamp: time.Now()}
	for _, k := range keys {
		res.Objects = append(res.Objects, store.PutObject{
			Key: k, Location: "s3://b/" + k.ObjectNameFor(bundle), ID: "etag-" + k.Algorithm,
		})
	}
	return res, nil
}

func (s *stubStore) HealthCheck(context.Context) error {
	if s.healthFn != nil {
		return s.healthFn()
	}
	return nil
}

func apiErr(code string, fault smithy.ErrorFault) error {
	return &smithy.GenericAPIError{Code: code, Message: code, Fault: fault}
}

func TestDestination_Identity(t *testing.T) {
	d := New()

	assert.Equal(t, "s3", d.Type())
	assert.NotEmpty(t, d.Name())
	assert.NotEmpty(t, d.Description())
	assert.False(t, d.SupportsAggregate())
	assert.NoError(t, d.Close(t.Context()))
}

func TestDestination_IsRegistered(t *testing.T) {
	assert.True(t, destination.IsRegistered("s3"))

	d, err := destination.Get("s3")

	require.NoError(t, err)
	assert.Equal(t, "s3", d.Type())
}

func TestGetConfigSchema(t *testing.T) {
	fields := map[string]destination.ConfigField{}
	for _, f := range New().GetConfigSchema() {
		fields[f.Name] = f
	}

	require.Contains(t, fields, "bucket")
	assert.True(t, fields["bucket"].Required)
	for _, name := range []string{"region", "prefix", "endpoint", "path_style", "max_object_size", "timeout"} {
		require.Contains(t, fields, name)
		assert.False(t, fields[name].Required, name)
	}
	for name, f := range fields {
		assert.NotEmpty(t, f.Description, name)
		assert.False(t, f.Sensitive, "no setting is a credential: %s", name)
		assert.NotContains(t, strings.ToLower(name), "key", "there are no credential settings")
		assert.NotContains(t, strings.ToLower(name), "secret", "there are no credential settings")
	}
}

func TestValidateConfig(t *testing.T) {
	tests := []struct {
		name    string
		config  map[string]any
		wantErr string
	}{
		{"minimal", map[string]any{"bucket": "b"}, ""},
		{"everything", map[string]any{
			"bucket": "b", "region": "us-east-1", "prefix": "team/prod", "endpoint": "http://localhost:9000",
			"path_style": true, "max_object_size": 1024, "timeout": "45s",
		}, ""},
		{"yaml shapes", map[string]any{"bucket": "b", "max_object_size": float64(2048), "path_style": "true"}, ""},
		{"string numbers", map[string]any{"bucket": "b", "max_object_size": "4096"}, ""},
		{"missing bucket", map[string]any{}, "bucket is required"},
		{"empty bucket", map[string]any{"bucket": "  "}, "bucket is required"},
		{"bucket is a url", map[string]any{"bucket": "s3://b"}, "not a path or URL"},
		{"bucket is a path", map[string]any{"bucket": "b/x"}, "not a path or URL"},
		{"bucket wrong type", map[string]any{"bucket": 5}, "must be a string"},
		{"prefix escapes", map[string]any{"bucket": "b", "prefix": "../x"}, "prefix"},
		{"endpoint not url", map[string]any{"bucket": "b", "endpoint": "localhost:9000"}, "http or https"},
		{"endpoint wrong scheme", map[string]any{"bucket": "b", "endpoint": "ftp://h"}, "http or https"},
		{"size zero", map[string]any{"bucket": "b", "max_object_size": 0}, "max_object_size"},
		{"size negative", map[string]any{"bucket": "b", "max_object_size": -1}, "max_object_size"},
		{"size fraction", map[string]any{"bucket": "b", "max_object_size": 1.5}, "whole number"},
		{"size not a number", map[string]any{"bucket": "b", "max_object_size": "big"}, "whole number"},
		{"size wrong type", map[string]any{"bucket": "b", "max_object_size": []string{}}, "whole number"},
		{"timeout invalid", map[string]any{"bucket": "b", "timeout": "soon"}, "duration"},
		{"timeout zero", map[string]any{"bucket": "b", "timeout": "0s"}, "timeout"},
		{"timeout wrong type", map[string]any{"bucket": "b", "timeout": 30}, "duration"},
		{"path_style invalid", map[string]any{"bucket": "b", "path_style": "maybe"}, "true or false"},
		{"path_style wrong type", map[string]any{"bucket": "b", "path_style": 1}, "boolean"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := New().ValidateConfig(tt.config)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestConfigure_RejectsInvalidAndKeepsPrevious(t *testing.T) {
	d := New()
	require.NoError(t, d.Configure(map[string]any{"bucket": "first"}))

	err := d.Configure(map[string]any{"bucket": ""})

	require.Error(t, err)
	assert.Equal(t, "first", d.config.Bucket, "a rejected configuration must not replace the working one")
}

func TestConfigure_ParsesValues(t *testing.T) {
	d := New()

	require.NoError(t, d.Configure(map[string]any{
		"bucket": " b ", "region": "eu-west-1", "prefix": "p", "endpoint": "https://s3.example.org",
		"path_style": true, "max_object_size": int64(99), "timeout": "7s",
	}))

	assert.Equal(t, &Config{
		Bucket: "b", Region: "eu-west-1", Prefix: "p", Endpoint: "https://s3.example.org",
		PathStyle: true, MaxObjectSize: 99, Timeout: 7 * time.Second,
	}, d.config)
}

func TestOpensStoreLazilyOnceAndAgainAfterReconfigure(t *testing.T) {
	var (
		opened []store.S3Config
		obs    = &store.Counters{}
	)
	d := New(WithObserver(obs))
	d.open = func(_ context.Context, cfg store.S3Config) (store.Store, error) {
		opened = append(opened, cfg)
		return &stubStore{}, nil
	}
	require.NoError(t, d.Configure(map[string]any{
		"bucket": "b", "region": "r", "prefix": "p", "endpoint": "http://h:9000", "path_style": true,
		"max_object_size": 123, "timeout": "9s",
	}))
	require.Empty(t, opened, "configuring must not need AWS access")

	for range 3 {
		_, err := d.Write(t.Context(), attestation("{}", map[string]string{"sha256": imageSHA}))
		require.NoError(t, err)
	}

	require.Len(t, opened, 1, "the store is opened once")
	got := opened[0]
	assert.Equal(t, "b", got.Bucket)
	assert.Equal(t, "r", got.Region)
	assert.Equal(t, "p", got.Prefix)
	assert.Equal(t, "http://h:9000", got.Endpoint)
	assert.True(t, got.UsePathStyle)
	assert.EqualValues(t, 123, got.Limits.MaxObjectSize)
	assert.Equal(t, 9*time.Second, got.Timeout)
	assert.Same(t, obs, got.Observer, "the observer reaches the store")

	require.NoError(t, d.Configure(map[string]any{"bucket": "other"}))
	_, err := d.Write(t.Context(), attestation("{}", map[string]string{"sha256": imageSHA}))
	require.NoError(t, err)
	require.Len(t, opened, 2, "reconfiguring opens a fresh store")
	assert.Equal(t, "other", opened[1].Bucket)
}

func TestWrite_UnconfiguredAndOpenFailure(t *testing.T) {
	att := attestation("{}", map[string]string{"sha256": imageSHA})

	_, err := New().Write(t.Context(), att)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bucket is required")
	assert.False(t, destination.IsRetryable(err))

	d := New()
	d.open = func(context.Context, store.S3Config) (store.Store, error) { return nil, errors.New("no credentials") }
	require.NoError(t, d.Configure(validConfig()))
	_, err = d.Write(t.Context(), att)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no credentials")
	assert.False(t, destination.IsRetryable(err), "a configuration problem is not retried")
}

func TestWrite_StoresUnderEverySubjectAndReturnsFirstLocation(t *testing.T) {
	d, fs := fileBacked(t)
	att := attestation(`{"signed":"bundle"}`,
		map[string]string{"gitCommit": commitSHA, "sha1": commitSHA},
		map[string]string{"gitTree": treeSHA},
	)

	result, err := d.Write(t.Context(), att)

	require.NoError(t, err)
	assert.Equal(t, int64(len(att.Bundle)), result.Size)
	assert.Equal(t, "2", result.Metadata["objects"], "sha1 is not a key")
	assert.Equal(t, "0", result.Metadata["existed"])
	assert.Contains(t, result.Location, "gitCommit", "the first object, in key order, is the result")
	assert.NotEmpty(t, result.ID)
	locations := strings.Split(result.Metadata["locations"], ",")
	require.Len(t, locations, 2)
	assert.Equal(t, result.Location, locations[0])
	assert.False(t, result.Timestamp.IsZero())

	for _, k := range []store.Key{{Algorithm: "gitCommit", Value: commitSHA}, {Algorithm: "gitTree", Value: treeSHA}} {
		got, getErr := fs.Get(t.Context(), k.Algorithm, k.Value)
		require.NoError(t, getErr)
		require.Len(t, got, 1, k.String())
		assert.Equal(t, att.Bundle, got[0], "the bundle is stored exactly as signed")
	}
}

func TestWrite_RepeatIsNotAnError(t *testing.T) {
	d, _ := fileBacked(t)
	att := attestation(`{"n":1}`, map[string]string{"sha256": imageSHA})

	first, err := d.Write(t.Context(), att)
	require.NoError(t, err)
	second, err := d.Write(t.Context(), att)

	require.NoError(t, err)
	assert.Equal(t, "0", first.Metadata["existed"])
	assert.Equal(t, "1", second.Metadata["existed"])
	assert.Equal(t, first.Location, second.Location)
}

func TestWrite_RejectsBadInput(t *testing.T) {
	d, _ := fileBacked(t)
	good := map[string]string{"sha256": imageSHA}

	tests := []struct {
		name string
		att  *destination.Attestation
		want error
	}{
		{"nil", nil, nil},
		{"collection", func() *destination.Attestation {
			a := attestation(`{"n":1}`, good)
			a.IsCollection = true
			return a
		}(), ErrCollectionNotSupported},
		{"empty bundle", attestation("", good), store.ErrEmptyBundle},
		{"no subjects", attestation(`{"n":1}`), store.ErrNoSubjects},
		{"only unusable digests", attestation(`{"n":1}`, map[string]string{"sha1": commitSHA, "run_id": "1"}), store.ErrNoSubjects},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := d.Write(t.Context(), tt.att)

			require.Error(t, err)
			assert.Nil(t, result)
			assert.False(t, destination.IsRetryable(err), "bad input is never retried")
			if tt.want != nil {
				assert.ErrorIs(t, err, tt.want)
			}
		})
	}
}

func TestWrite_RejectsOversizedBundle(t *testing.T) {
	fs, err := store.NewFileStore(store.FileConfig{Root: t.TempDir(), Limits: store.Limits{MaxObjectSize: 8}})
	require.NoError(t, err)
	d := New(WithStore(fs))
	require.NoError(t, d.Configure(validConfig()))

	_, err = d.Write(t.Context(), attestation(strings.Repeat("x", 9), map[string]string{"sha256": imageSHA}))

	require.ErrorIs(t, err, store.ErrObjectTooLarge)
	assert.False(t, destination.IsRetryable(err))
}

func TestWrite_CanceledContext(t *testing.T) {
	d, _ := fileBacked(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := d.Write(ctx, attestation(`{"n":1}`, map[string]string{"sha256": imageSHA}))

	require.Error(t, err)
	assert.False(t, destination.IsRetryable(err))
}

func TestRetryable(t *testing.T) {
	alive := t.Context()
	dead, cancel := context.WithCancel(t.Context())
	cancel()

	tests := []struct {
		name string
		ctx  context.Context
		err  error
		want bool
	}{
		{"invalid key", alive, store.ErrInvalidKey, false},
		{"empty bundle", alive, store.ErrEmptyBundle, false},
		{"no subjects", alive, store.ErrNoSubjects, false},
		{"too large", alive, fmt.Errorf("x: %w", store.ErrObjectTooLarge), false},
		{"canceled", alive, context.Canceled, false},
		{"store timeout, caller alive", alive, fmt.Errorf("put: %w", context.DeadlineExceeded), true},
		{"deadline, caller done", dead, context.DeadlineExceeded, false},
		{"access denied", alive, apiErr("AccessDenied", smithy.FaultClient), false},
		{"no such bucket", alive, apiErr("NoSuchBucket", smithy.FaultClient), false},
		{"bad digest", alive, apiErr("BadDigest", smithy.FaultClient), false},
		{"conditional conflict", alive, apiErr("ConditionalRequestConflict", smithy.FaultClient), true},
		{"slow down", alive, apiErr("SlowDown", smithy.FaultClient), true},
		{"internal error", alive, apiErr("InternalError", smithy.FaultServer), true},
		{"unknown fault", alive, apiErr("Weird", smithy.FaultUnknown), true},
		{"network error", alive, errors.New("connection reset by peer"), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, retryable(tt.ctx, tt.err))
		})
	}
}

func TestWrite_ClassifiesStoreErrors(t *testing.T) {
	att := attestation(`{"n":1}`, map[string]string{"sha256": imageSHA})

	denied := &stubStore{putErrs: []error{apiErr("AccessDenied", smithy.FaultClient)}}
	d := New(WithStore(denied))
	require.NoError(t, d.Configure(validConfig()))
	_, err := d.Write(t.Context(), att)
	require.Error(t, err)
	assert.False(t, destination.IsRetryable(err))

	flaky := &stubStore{putErrs: []error{apiErr("InternalError", smithy.FaultServer)}}
	d = New(WithStore(flaky))
	require.NoError(t, d.Configure(validConfig()))
	_, err = d.Write(t.Context(), att)
	require.Error(t, err)
	assert.True(t, destination.IsRetryable(err))
	assert.Contains(t, err.Error(), "att-1", "the attestation id is in the error")
}

func manager(t *testing.T, d destination.Destination) *destination.Manager {
	t.Helper()
	m := destination.NewManager(&destination.ManagerConfig{
		RetryPolicy: destination.RetryPolicy{
			MaxAttempts: 3, InitialDelay: time.Millisecond, MaxDelay: 2 * time.Millisecond, Multiplier: 1,
		},
	}, logger.NewNoop())
	require.NoError(t, m.Add("s3", d))
	return m
}

func TestManager_RetriesTransientFailures(t *testing.T) {
	stub := &stubStore{putErrs: []error{
		apiErr("InternalError", smithy.FaultServer),
		apiErr("SlowDown", smithy.FaultClient),
	}}
	d := New(WithStore(stub))
	require.NoError(t, d.Configure(validConfig()))

	res, err := manager(t, d).Write(t.Context(),
		attestation(`{"n":1}`, map[string]string{"sha256": imageSHA}),
		destination.WriteOptions{FailurePolicy: destination.FailurePolicyFailFast})

	require.NoError(t, err)
	assert.Equal(t, 3, stub.puts, "two transient failures, then success")
	assert.Contains(t, res.Successful, "s3")
}

func TestManager_DoesNotRetryPermanentFailures(t *testing.T) {
	stub := &stubStore{putErrs: []error{apiErr("AccessDenied", smithy.FaultClient)}}
	d := New(WithStore(stub))
	require.NoError(t, d.Configure(validConfig()))

	_, err := manager(t, d).Write(t.Context(),
		attestation(`{"n":1}`, map[string]string{"sha256": imageSHA}),
		destination.WriteOptions{FailurePolicy: destination.FailurePolicyFailFast})

	require.Error(t, err, "fail-fast makes the CI job fail")
	assert.Equal(t, 1, stub.puts, "a permission error is tried once")
}

func TestManager_RefusesCollectionsUnderFailFast(t *testing.T) {
	stub := &stubStore{}
	d := New(WithStore(stub))
	require.NoError(t, d.Configure(validConfig()))
	att := attestation(`{"n":1}`, map[string]string{"sha256": imageSHA})
	att.IsCollection = true

	_, err := manager(t, d).Write(t.Context(), att, destination.WriteOptions{FailurePolicy: destination.FailurePolicyFailFast})

	require.ErrorIs(t, err, ErrCollectionNotSupported)
	assert.Zero(t, stub.puts, "nothing is written for a collection")
}

func TestWriteBatch(t *testing.T) {
	d, fs := fileBacked(t)
	a := attestation(`{"n":"a"}`, map[string]string{"sha256": imageSHA})
	b := attestation(`{"n":"b"}`, map[string]string{"gitCommit": commitSHA})

	results, err := d.WriteBatch(t.Context(), []*destination.Attestation{a, b}, destination.WriteOptions{})

	require.NoError(t, err)
	require.Len(t, results, 2)
	assert.Contains(t, results[0].Location, "sha256", "results keep the input order")
	assert.Contains(t, results[1].Location, "gitCommit")
	got, err := fs.Get(t.Context(), "gitCommit", commitSHA)
	require.NoError(t, err)
	assert.Len(t, got, 1)

	empty, err := d.WriteBatch(t.Context(), nil, destination.WriteOptions{})
	require.NoError(t, err)
	assert.Empty(t, empty)
}

func TestWriteBatch_StopsAtFirstFailureWithPartialResults(t *testing.T) {
	d, _ := fileBacked(t)
	good := attestation(`{"n":1}`, map[string]string{"sha256": imageSHA})
	bad := attestation(`{"n":2}`)
	never := attestation(`{"n":3}`, map[string]string{"gitCommit": commitSHA})

	results, err := d.WriteBatch(t.Context(), []*destination.Attestation{good, bad, never}, destination.WriteOptions{})

	require.ErrorIs(t, err, store.ErrNoSubjects)
	assert.Len(t, results, 1, "what was written before the failure is reported")
}

func TestHealthCheck(t *testing.T) {
	stub := &stubStore{}
	d := New(WithStore(stub))
	require.NoError(t, d.Configure(validConfig()))
	require.NoError(t, d.HealthCheck(t.Context()))

	stub.healthFn = func() error { return errors.New("bucket not found") }
	err := d.HealthCheck(t.Context())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "bucket not found")

	unconfigured := New()
	require.Error(t, unconfigured.HealthCheck(t.Context()))
}
