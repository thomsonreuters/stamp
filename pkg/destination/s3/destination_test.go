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
	"net/http"
	"net/http/httptest"
	"slices"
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
	metadata []map[string]string
	puts     int
	healthFn func() error
}

func (s *stubStore) Get(context.Context, string, string) ([][]byte, error) { return nil, nil }

func (s *stubStore) Put(_ context.Context, bundle []byte, subjects []intoto.Subject, opts ...store.PutOption) (*store.PutResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.metadata = append(s.metadata, store.PutMetadata(opts...))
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

func TestDestination_DoesNotStoreCollections(t *testing.T) {
	d := New()

	assert.False(t, d.SupportsCollections())
	assert.False(t, destination.SupportsCollections(d))
}

func TestValidateConfig_RejectsUnknownSettings(t *testing.T) {
	tests := []struct {
		name       string
		config     map[string]any
		wantErr    []string
		wantNoHint bool
	}{
		{"typo", map[string]any{"bucket": "b", "regoin": "us-east-1"}, []string{"unknown setting regoin", "valid: bucket, region"}, true},
		{"several are sorted", map[string]any{"bucket": "b", "zeta": 1, "alpha": 2}, []string{"unknown setting alpha, zeta"}, true},
		{
			"access key",
			map[string]any{"bucket": "b", "access_key": "AKIA-SECRET-VALUE-1"},
			[]string{"unknown setting access_key", "no credential settings"},
			false,
		},
		{"secret", map[string]any{"bucket": "b", "secret_access_key": "SECRET-VALUE-2"}, []string{"no credential settings"}, false},
		{"session token", map[string]any{"bucket": "b", "session_token": "SECRET-VALUE-3"}, []string{"no credential settings"}, false},
		{"profile", map[string]any{"bucket": "b", "profile": "prod"}, []string{"no credential settings"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := New().ValidateConfig(tt.config)

			require.Error(t, err)
			for _, want := range tt.wantErr {
				assert.Contains(t, err.Error(), want)
			}
			if tt.wantNoHint {
				assert.NotContains(t, err.Error(), "credential")
			}
			for _, secret := range []string{"AKIA-SECRET-VALUE-1", "SECRET-VALUE-2", "SECRET-VALUE-3"} {
				assert.NotContains(t, err.Error(), secret, "a value must never appear in an error")
			}
		})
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
		{"algorithms list", map[string]any{"bucket": "b", "algorithms": []any{"gitCommit", "gitTree"}}, ""},
		{"algorithms strings", map[string]any{"bucket": "b", "algorithms": []string{"sha256"}}, ""},
		{"algorithms flag form", map[string]any{"bucket": "b", "algorithms": " gitCommit , sha256 "}, ""},
		{"algorithms unknown name", map[string]any{"bucket": "b", "algorithms": []any{"gitCommit", "sha1"}}, `unsupported digest name "sha1"`},
		{"algorithms wrong entry", map[string]any{"bucket": "b", "algorithms": []any{"gitCommit", 5}}, "list of strings"},
		{"algorithms wrong type", map[string]any{"bucket": "b", "algorithms": 5}, "list of strings"},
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

func TestAlgorithms_ParsedFromEveryShape(t *testing.T) {
	for name, raw := range map[string]any{
		"yaml list": []any{"gitCommit", "gitTree"},
		"string":    "gitCommit,gitTree",
		"spaced":    " gitCommit , gitTree ,",
		"slice":     []string{"gitCommit", "gitTree"},
	} {
		cfg, err := configFromMap(map[string]any{"bucket": "b", "algorithms": raw})

		require.NoError(t, err, name)
		assert.Equal(t, []string{"gitCommit", "gitTree"}, cfg.Algorithms, name)
	}

	cfg, err := configFromMap(map[string]any{"bucket": "b"})
	require.NoError(t, err)
	assert.Empty(t, cfg.Algorithms, "unset means every supported digest")
}

func gitStatementDigests() map[string]string {
	return map[string]string{"gitCommit": commitSHA, "sha1": commitSHA, "sha256": imageSHA}
}

func TestWrite_AlgorithmsLimitWhatIsWritten(t *testing.T) {
	t.Run("a git attestation carries a sha256 too: all by default", func(t *testing.T) {
		d, fs := fileBacked(t)

		result, err := d.Write(t.Context(), attestation(`{"n":1}`, gitStatementDigests()))

		require.NoError(t, err)
		assert.Equal(t, "2", result.Metadata["objects"])
		got, getErr := fs.Get(t.Context(), "sha256", imageSHA)
		require.NoError(t, getErr)
		assert.Len(t, got, 1)
	})

	t.Run("limited to gitCommit", func(t *testing.T) {
		fs, err := store.NewFileStore(store.FileConfig{Root: t.TempDir()})
		require.NoError(t, err)
		d := New(WithStore(fs))
		require.NoError(t, d.Configure(map[string]any{"bucket": "b", "algorithms": []any{"gitCommit"}}))

		result, err := d.Write(t.Context(), attestation(`{"n":1}`, gitStatementDigests()))

		require.NoError(t, err)
		assert.Equal(t, "1", result.Metadata["objects"], "the sha256 digest is not written")
		assert.Contains(t, result.Location, "gitCommit")
		got, getErr := fs.Get(t.Context(), "sha256", imageSHA)
		require.NoError(t, getErr)
		assert.Empty(t, got, "nothing is written under a digest the role may not write")
		got, getErr = fs.Get(t.Context(), "gitCommit", commitSHA)
		require.NoError(t, getErr)
		assert.Len(t, got, 1)
	})

	t.Run("nothing left to key by is an error, never a silent skip", func(t *testing.T) {
		stub := &stubStore{}
		d := New(WithStore(stub))
		require.NoError(t, d.Configure(map[string]any{"bucket": "b", "algorithms": "gitTree"}))

		_, err := d.Write(t.Context(), attestation(`{"n":1}`, gitStatementDigests()))

		require.ErrorIs(t, err, store.ErrNoSubjects)
		assert.False(t, destination.IsRetryable(err))
	})

	t.Run("the input subjects are not modified", func(t *testing.T) {
		fs, err := store.NewFileStore(store.FileConfig{Root: t.TempDir()})
		require.NoError(t, err)
		d := New(WithStore(fs))
		require.NoError(t, d.Configure(map[string]any{"bucket": "b", "algorithms": "gitCommit"}))
		att := attestation(`{"n":1}`, gitStatementDigests())

		_, err = d.Write(t.Context(), att)

		require.NoError(t, err)
		assert.Len(t, att.Subjects[0].Digest, 3, "other destinations on the same attestation still see every digest")
	})
}

// A setting that accepts any value would let a typo or a wrong type through
// unnoticed. Every setting the schema lists must refuse a value of the wrong type.
func TestEverySettingRejectsAValueOfTheWrongType(t *testing.T) {
	wrong := struct{ unexpected bool }{true}

	for _, key := range knownKeys {
		t.Run(key, func(t *testing.T) {
			config := map[string]any{"bucket": "b"}
			config[key] = wrong

			err := New().ValidateConfig(config)

			require.Error(t, err, "%s accepted a value of type %T", key, wrong)
		})
	}
}

func TestSchemaAndKnownSettingsAgree(t *testing.T) {
	inSchema := map[string]bool{}
	for _, field := range New().GetConfigSchema() {
		inSchema[field.Name] = true
		assert.Contains(t, knownKeys, field.Name, "the schema lists %s, but the destination does not accept it", field.Name)
	}
	for _, key := range knownKeys {
		assert.True(t, inSchema[key], "the destination accepts %s, but the schema does not document it", key)
	}
}

func TestConflictingSettingsAreRejected(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]any
		want   string
	}{
		{"bucket and prefix look like one path", map[string]any{"bucket": "b/team", "prefix": "x"}, "not a path or URL"},
		{"algorithm limited to a name the store cannot key", map[string]any{"bucket": "b", "algorithms": "sha1"}, "unsupported digest name"},
		{"a size limit and a timeout that cannot both hold", map[string]any{"bucket": "b", "max_object_size": 0, "timeout": "0s"}, "max_object_size"},
		{
			"credentials alongside a valid bucket",
			map[string]any{"bucket": "b", "access_key_id": "x", "secret_access_key": "y"},
			"no credential settings",
		},
		{"a kms key, which the bucket policy owns", map[string]any{"bucket": "b", "kms_key_id": "k", "encryption": "aws:kms"}, "unknown setting"},
		{
			"a key template, which the digest layout replaces",
			map[string]any{"bucket": "b", "key_template": "${id}.json"},
			"unknown setting key_template",
		},
		{"a storage class", map[string]any{"bucket": "b", "storage_class": "GLACIER"}, "unknown setting storage_class"},
		{"overwrite, which a conditional write forbids", map[string]any{"bucket": "b", "overwrite": true}, "unknown setting overwrite"},
		{"an upload path, which the key layout replaces", map[string]any{"bucket": "b", "path": "./x/${id}"}, "unknown setting path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := New().ValidateConfig(tt.config)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)

			// Configure refuses it too, and keeps the working configuration.
			d := New()
			require.NoError(t, d.Configure(map[string]any{"bucket": "kept"}))
			require.Error(t, d.Configure(tt.config))
			assert.Equal(t, "kept", d.config.Bucket)
		})
	}
}

func TestWrite_PassesThePredicateTypeAsAHint(t *testing.T) {
	stub := &stubStore{}
	d := New(WithStore(stub))
	require.NoError(t, d.Configure(validConfig()))

	withType := attestation(`{"n":1}`, map[string]string{"sha256": imageSHA})
	withType.PredicateType = "https://github.com/thomsonreuters/stamp/git/v1"
	_, err := d.Write(t.Context(), withType)
	require.NoError(t, err)

	_, err = d.Write(t.Context(), attestation(`{"n":2}`, map[string]string{"sha256": imageSHA}))
	require.NoError(t, err)

	require.Len(t, stub.metadata, 2)
	assert.Equal(t, map[string]string{"predicate-type": "https://github.com/thomsonreuters/stamp/git/v1"}, stub.metadata[0])
	assert.Empty(t, stub.metadata[1], "no predicate type, no hint")
}

// The unit tests above build errors by hand, with the fault already set. The
// real SDK does not set it on the S3 errors it decodes, so a classifier that
// relied on it retried every real error. This drives the real SDK against a
// local server to see how each response is classified.
func TestRetryable_ClassifiesWhatTheRealSDKReturns(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_MAX_ATTEMPTS", "1") // the SDK's own retries are not under test

	tests := []struct {
		status int
		code   string
		want   bool
	}{
		{http.StatusForbidden, "AccessDenied", false},
		{http.StatusNotFound, "NoSuchBucket", false},
		{http.StatusBadRequest, "BadDigest", false},
		{http.StatusUnauthorized, "InvalidAccessKeyId", false},
		{http.StatusRequestEntityTooLarge, "EntityTooLarge", false},
		{http.StatusInternalServerError, "InternalError", true},
		{http.StatusServiceUnavailable, "SlowDown", true},
		{http.StatusBadGateway, "BadGateway", true},
		{http.StatusTooManyRequests, "ThrottlingException", true},
		{http.StatusRequestTimeout, "RequestTimeout", true},
		{http.StatusConflict, "ConditionalRequestConflict", true},
	}
	for _, tt := range tests {
		t.Run(fmt.Sprintf("%d %s", tt.status, tt.code), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tt.status)
				_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><Error><Code>%s</Code><Message>m</Message></Error>`, tt.code)
			}))
			defer server.Close()
			d := New()
			require.NoError(t, d.Configure(map[string]any{"bucket": "b", "endpoint": server.URL, "path_style": true, "timeout": "5s"}))

			_, err := d.Write(t.Context(), attestation(`{"n":1}`, map[string]string{"sha256": imageSHA}))

			require.Error(t, err)
			assert.Equal(t, tt.want, destination.IsRetryable(err))
		})
	}

	t.Run("a refused connection is retried", func(t *testing.T) {
		server := httptest.NewServer(http.NotFoundHandler())
		url := server.URL
		server.Close()
		d := New()
		require.NoError(t, d.Configure(map[string]any{"bucket": "b", "endpoint": url, "path_style": true, "timeout": "5s"}))

		_, err := d.Write(t.Context(), attestation(`{"n":1}`, map[string]string{"sha256": imageSHA}))

		require.Error(t, err)
		assert.True(t, destination.IsRetryable(err), "nothing answered, so trying again may help")
	})
}

// taggedStore is a store that remembers which configuration it was opened for,
// and records which digest names each write handed it.
type taggedStore struct {
	bucket string
	rec    *writeRecorder
}

type writeRecord struct {
	bucket     string
	algorithms []string
}

type writeRecorder struct {
	mu     sync.Mutex
	writes []writeRecord
}

func (r *writeRecorder) add(w writeRecord) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, w)
}

func (s *taggedStore) Get(context.Context, string, string) ([][]byte, error) { return nil, nil }
func (s *taggedStore) HealthCheck(context.Context) error                     { return nil }

func (s *taggedStore) Put(_ context.Context, bundle []byte, subjects []intoto.Subject, _ ...store.PutOption) (*store.PutResult, error) {
	seen := map[string]bool{}
	for _, subject := range subjects {
		for algorithm := range subject.Digest {
			seen[algorithm] = true
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	slices.Sort(names)
	s.rec.add(writeRecord{bucket: s.bucket, algorithms: names})

	keys, err := store.KeysFromSubjects(subjects)
	if err != nil {
		return nil, err
	}
	result := &store.PutResult{Timestamp: time.Now()}
	for _, key := range keys {
		result.Objects = append(result.Objects, store.PutObject{Key: key, Location: "s3://" + s.bucket + "/" + key.ObjectNameFor(bundle)})
	}
	return result, nil
}

// reconfigurable returns a destination whose store remembers its bucket.
func reconfigurable(rec *writeRecorder) *Destination {
	d := New()
	d.open = func(_ context.Context, cfg store.S3Config) (store.Store, error) {
		return &taggedStore{bucket: cfg.Bucket, rec: rec}, nil
	}
	return d
}

var (
	configA = map[string]any{"bucket": "bucket-a", "algorithms": []any{"gitCommit"}}
	configB = map[string]any{"bucket": "bucket-b", "algorithms": []any{"sha256"}}
)

// A write must use one configuration from start to finish. The bucket and the
// digest names it may write under belong together: the role that can write to
// one bucket's prefix may not be allowed to write under the other's. If
// Configure runs while a write is between choosing its store and choosing its
// filter, the write can pair the old bucket with the new filter, a combination
// neither configuration asks for.
func TestWrite_UsesOneConfigurationThroughout(t *testing.T) {
	rec := &writeRecorder{}
	d := reconfigurable(rec)
	require.NoError(t, d.Configure(configA))
	att := attestation(`{"n":1}`, map[string]string{"gitCommit": commitSHA, "sha256": imageSHA})

	stop := make(chan struct{})
	var reconfiguring, writing sync.WaitGroup
	reconfiguring.Go(func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
			}
			cfg := configA
			if i%2 == 1 {
				cfg = configB
			}
			assert.NoError(t, d.Configure(cfg))
		}
	})
	const writers, writesEach = 8, 400
	for range writers {
		writing.Go(func() {
			for range writesEach {
				_, err := d.Write(t.Context(), att)
				assert.NoError(t, err)
			}
		})
	}
	writing.Wait()
	close(stop)
	reconfiguring.Wait()

	wantAlgorithms := map[string][]string{"bucket-a": {"gitCommit"}, "bucket-b": {"sha256"}}
	seen := map[string]int{}
	mixed := 0
	for _, w := range rec.writes {
		seen[w.bucket]++
		if !slices.Equal(w.algorithms, wantAlgorithms[w.bucket]) {
			mixed++
		}
	}
	assert.Zero(t, mixed, "a write paired a bucket with another configuration's digest filter")
	assert.Positive(t, seen["bucket-a"], "the test must exercise both configurations")
	assert.Positive(t, seen["bucket-b"], "the test must exercise both configurations")
}

// blockingStore holds a write inside Put until the test lets it go.
type blockingStore struct {
	*taggedStore
	entered chan struct{}
	release chan struct{}
}

func (s *blockingStore) Put(ctx context.Context, bundle []byte, subjects []intoto.Subject, opts ...store.PutOption) (*store.PutResult, error) {
	close(s.entered)
	<-s.release
	return s.taggedStore.Put(ctx, bundle, subjects, opts...)
}

// Configure while a write is in flight must not change that write: it goes on
// with the store and filter it started with. The next write uses the new ones.
func TestWrite_AConfigureDuringAWriteDoesNotChangeThatWrite(t *testing.T) {
	rec := &writeRecorder{}
	blocking := &blockingStore{
		taggedStore: &taggedStore{bucket: "bucket-a", rec: rec},
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
	}
	d := New()
	d.open = func(_ context.Context, cfg store.S3Config) (store.Store, error) {
		if cfg.Bucket == "bucket-a" {
			return blocking, nil
		}
		return &taggedStore{bucket: cfg.Bucket, rec: rec}, nil
	}
	require.NoError(t, d.Configure(configA))
	att := attestation(`{"n":1}`, map[string]string{"gitCommit": commitSHA, "sha256": imageSHA})

	done := make(chan *destination.WriteResult, 1)
	go func() {
		result, err := d.Write(t.Context(), att)
		assert.NoError(t, err)
		done <- result
	}()
	<-blocking.entered

	require.NoError(t, d.Configure(configB), "Configure must not wait for a write that is in flight")
	close(blocking.release)
	first := <-done

	require.NotNil(t, first)
	assert.Contains(t, first.Location, "bucket-a", "the write that started under A finishes under A")
	assert.Equal(t, "1", first.Metadata["objects"], "with A's filter: gitCommit only")

	second, err := d.Write(t.Context(), att)
	require.NoError(t, err)
	assert.Contains(t, second.Location, "bucket-b", "the next write uses the new configuration")
	assert.Equal(t, []writeRecord{
		{bucket: "bucket-a", algorithms: []string{"gitCommit"}},
		{bucket: "bucket-b", algorithms: []string{"sha256"}},
	}, rec.writes)
}

// The manager sizes its write budget from this, so a configured timeout longer
// than its default per-attempt limit is not cut short.
func TestDestination_WriteTimeoutIsTheConfiguredTimeout(t *testing.T) {
	d := New()
	require.NoError(t, d.Configure(map[string]any{"bucket": "b"}))
	assert.Equal(t, store.DefaultS3Timeout, d.WriteTimeout())

	require.NoError(t, d.Configure(map[string]any{"bucket": "b", "timeout": "3m"}))
	assert.Equal(t, 3*time.Minute, d.WriteTimeout())

	var _ destination.WriteTimeouter = d
}

// waitingStore blocks in Put until its context ends, as a hung bucket would.
type waitingStore struct {
	taggedStore
	entered chan struct{}
}

func (s *waitingStore) Put(ctx context.Context, _ []byte, _ []intoto.Subject, _ ...store.PutOption) (*store.PutResult, error) {
	close(s.entered)
	<-ctx.Done()
	return nil, ctx.Err()
}

// The limit announced to the manager is the limit a write is held to, even when
// the store was built without it (an injected store has a timeout of its own).
func TestWrite_EnforcesTheAnnouncedTimeout(t *testing.T) {
	hung := &waitingStore{entered: make(chan struct{})}
	d := New(WithStore(hung))
	require.NoError(t, d.Configure(map[string]any{"bucket": "b", "timeout": "50ms"}))
	require.Equal(t, 50*time.Millisecond, d.WriteTimeout())

	began := time.Now()
	_, err := d.Write(t.Context(), attestation(`{"n":1}`, map[string]string{"gitCommit": commitSHA}))

	require.ErrorIs(t, err, context.DeadlineExceeded)
	assert.Less(t, time.Since(began), 5*time.Second, "the write is cut off at its own limit")
	assert.True(t, destination.IsRetryable(err), "the destination's own limit expiring is retryable while the caller has time")
}

// A write that began under one configuration keeps its time limit when Configure
// changes it: the limit is part of the snapshot, like the store and the filter.
func TestWrite_AConfigureDuringAWriteKeepsThatWritesTimeout(t *testing.T) {
	hung := &waitingStore{entered: make(chan struct{})}
	d := New()
	d.open = func(_ context.Context, cfg store.S3Config) (store.Store, error) {
		if cfg.Bucket == "bucket-a" {
			return hung, nil
		}
		return &taggedStore{bucket: cfg.Bucket, rec: &writeRecorder{}}, nil
	}
	require.NoError(t, d.Configure(map[string]any{"bucket": "bucket-a", "timeout": "100ms"}))

	errs := make(chan error, 1)
	go func() {
		_, err := d.Write(t.Context(), attestation(`{"n":1}`, map[string]string{"gitCommit": commitSHA}))
		errs <- err
	}()
	<-hung.entered
	require.NoError(t, d.Configure(map[string]any{"bucket": "bucket-b", "timeout": "1h"}))

	select {
	case err := <-errs:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(10 * time.Second):
		t.Fatal("the write took the new configuration's hour-long limit")
	}
	assert.Equal(t, time.Hour, d.WriteTimeout(), "the next write is announced and held to the new limit")
}

// hintStore stores the write and reports hints it could not keep.
type hintStore struct {
	*taggedStore
	dropped []store.DroppedHint
}

func (s *hintStore) Put(ctx context.Context, bundle []byte, subjects []intoto.Subject, opts ...store.PutOption) (*store.PutResult, error) {
	result, err := s.taggedStore.Put(ctx, bundle, subjects, opts...)
	if result != nil {
		result.DroppedHints = s.dropped
	}
	return result, err
}

// The write result says what was stored without, so a caller does not have to
// guess why a hint is missing.
func TestWrite_ReportsHintsTheStoreDropped(t *testing.T) {
	att := attestation(`{"n":1}`, map[string]string{"gitCommit": commitSHA})

	tests := []struct {
		name    string
		dropped []store.DroppedHint
		want    string
	}{
		{"none dropped: no entry", nil, ""},
		{"one", []store.DroppedHint{{Key: "predicate-type", Reason: store.HintDroppedTooLarge}}, "predicate-type (too_large)"},
		{"several", []store.DroppedHint{{Key: "a", Reason: "empty"}, {Key: "b", Reason: "not_ascii"}}, "a (empty), b (not_ascii)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := New(WithStore(&hintStore{taggedStore: &taggedStore{bucket: "b", rec: &writeRecorder{}}, dropped: tt.dropped}))
			require.NoError(t, d.Configure(map[string]any{"bucket": "b"}))

			result, err := d.Write(t.Context(), att)

			require.NoError(t, err, "a dropped hint does not fail the write")
			got, present := result.Metadata[destination.MetadataHintsDropped]
			assert.Equal(t, tt.want != "", present)
			assert.Equal(t, tt.want, got)
		})
	}
}
