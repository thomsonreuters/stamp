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

package store_test

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/store"
	"github.com/thomsonreuters/stamp/pkg/store/storetest"
)

const (
	testBucket = "attestations"
	imageValue = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
)

func imageSubject() []intoto.Subject {
	return []intoto.Subject{{Name: "image", Digest: map[string]string{"sha256": imageValue}}}
}

func newS3Store(t *testing.T, fake *fakeS3, cfg store.S3Config) *store.S3Store {
	t.Helper()
	if cfg.Bucket == "" {
		cfg.Bucket = testBucket
	}
	s, err := store.NewS3Store(fake, cfg)
	require.NoError(t, err)
	return s
}

func s3Harness(prefix string) storetest.Harness {
	var current *fakeS3
	return storetest.Harness{
		New: func(t *testing.T, limits store.Limits, obs store.Observer) store.Store {
			t.Helper()
			current = newFakeS3()
			return newS3Store(t, current, store.S3Config{Prefix: prefix, Limits: limits, Observer: obs})
		},
		Inject: func(t *testing.T, _ store.Store, key store.Key, name string, data []byte) {
			t.Helper()
			current.put(store.JoinPrefix(prefix, key.Prefix())+name, data)
		},
	}
}

func TestS3Store_Contract(t *testing.T) {
	storetest.Run(t, s3Harness(""))
}

func TestS3Store_Contract_WithPrefix(t *testing.T) {
	storetest.Run(t, s3Harness("team-1/prod"))
}

func TestNewS3Store_Validation(t *testing.T) {
	_, err := store.NewS3Store(nil, store.S3Config{Bucket: "b"})
	require.Error(t, err)

	_, err = store.NewS3Store(newFakeS3(), store.S3Config{})
	require.Error(t, err)

	_, err = store.NewS3Store(newFakeS3(), store.S3Config{Bucket: "b", Prefix: "a/../b"})
	require.ErrorIs(t, err, store.ErrInvalidKey)
}

func TestS3Store_PutSendsConditionalWriteChecksumAndContentType(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{Prefix: "team-1"})
	bundle := []byte(`{"bundle":true}`)

	result, err := s.Put(t.Context(), bundle, imageSubject())

	require.NoError(t, err)
	require.Len(t, fake.puts, 1)
	in := fake.puts[0]
	assert.Equal(t, testBucket, aws.ToString(in.Bucket))
	assert.Equal(t, "*", aws.ToString(in.IfNoneMatch), "writes must be conditional")
	assert.Equal(t, store.ContentType, aws.ToString(in.ContentType))
	assert.NotEmpty(t, aws.ToString(in.ChecksumSHA256), "an S3 SHA-256 checksum must be sent")

	wantKey := "team-1/sha256/" + imageValue + "/" + store.BundleDigest(bundle) + ".sigstore.json"
	assert.Equal(t, wantKey, aws.ToString(in.Key))
	assert.Equal(t, []string{wantKey}, fake.keys())
	assert.Equal(t, "s3://"+testBucket+"/"+wantKey, result.Objects[0].Location)
	assert.Equal(t, "etag-1", result.Objects[0].ID, "the S3 ETag is the object ID, without quotes")
}

func TestS3Store_ExistingObjectKeepsDigestAsID(t *testing.T) {
	s := newS3Store(t, newFakeS3(), store.S3Config{})
	bundle := []byte(`{"n":1}`)
	_, err := s.Put(t.Context(), bundle, imageSubject())
	require.NoError(t, err)

	again, err := s.Put(t.Context(), bundle, imageSubject())

	require.NoError(t, err, "412 Precondition Failed means already stored")
	assert.True(t, again.Objects[0].Existed)
	assert.Equal(t, store.BundleDigest(bundle), again.Objects[0].ID)
}

func TestS3Store_PutRetriesConflictingConditionalWrite(t *testing.T) {
	fake := newFakeS3()
	fake.putErr = func(_ string, attempt int) error {
		if attempt < 3 {
			return apiError(http.StatusConflict, "ConditionalRequestConflict")
		}
		return nil
	}
	s := newS3Store(t, fake, store.S3Config{})

	result, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())

	require.NoError(t, err)
	assert.False(t, result.Objects[0].Existed)
	assert.Len(t, fake.keys(), 1)
}

func TestS3Store_PutGivesUpOnPersistentConflict(t *testing.T) {
	fake := newFakeS3()
	fake.putErr = func(string, int) error { return apiError(http.StatusConflict, "ConditionalRequestConflict") }
	s := newS3Store(t, fake, store.S3Config{})

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())

	require.Error(t, err)
	assert.Empty(t, fake.keys())
	for _, attempts := range fake.putAttemp {
		assert.Equal(t, 3, attempts)
	}
}

func TestS3Store_PutReturnsOtherErrors(t *testing.T) {
	fake := newFakeS3()
	fake.putErr = func(string, int) error { return apiError(http.StatusForbidden, "AccessDenied") }
	s := newS3Store(t, fake, store.S3Config{})

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "AccessDenied")
	assert.Equal(t, 1, fake.putAttemp[fake.firstAttemptKey()], "a denied write is not retried")
}

func TestS3Store_PutPartialFailureIsRepairedByRerun(t *testing.T) {
	fake := newFakeS3()
	failTree := true
	fake.putErr = func(key string, _ int) error {
		if failTree && strings.HasPrefix(key, "gitTree/") {
			return apiError(http.StatusInternalServerError, "InternalError")
		}
		return nil
	}
	s := newS3Store(t, fake, store.S3Config{})
	subjects := []intoto.Subject{{Digest: map[string]string{
		"gitCommit": "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
		"gitTree":   "7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e",
	}}}
	bundle := []byte(`{"n":1}`)

	_, err := s.Put(t.Context(), bundle, subjects)
	require.Error(t, err, "a partial write must fail so the CI job shows the gap")
	require.Len(t, fake.keys(), 1)

	failTree = false
	result, err := s.Put(t.Context(), bundle, subjects)

	require.NoError(t, err)
	assert.Len(t, fake.keys(), 2)
	existed := 0
	for _, obj := range result.Objects {
		if obj.Existed {
			existed++
		}
	}
	assert.Equal(t, 1, existed, "the object written the first time is left alone")
}

func TestS3Store_GetPaginatesAndIsolatesPrefixes(t *testing.T) {
	fake := newFakeS3()
	fake.pageSize = 2
	s := newS3Store(t, fake, store.S3Config{})
	var want [][]byte
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		bundle := []byte(`{"n":"` + n + `"}`)
		want = append(want, bundle)
		_, err := s.Put(t.Context(), bundle, imageSubject())
		require.NoError(t, err)
	}
	_, err := s.Put(t.Context(), []byte(`{"other":true}`), []intoto.Subject{{Digest: map[string]string{
		"sha256": strings.Repeat("b", 64),
	}}})
	require.NoError(t, err)

	got, err := s.Get(t.Context(), "sha256", imageValue)

	require.NoError(t, err)
	assert.ElementsMatch(t, want, got)
	assert.Equal(t, 3, fake.listCalls, "five objects at two per page take three list calls")
}

func TestS3Store_GetStopsListingAtObjectLimit(t *testing.T) {
	fake := newFakeS3()
	fake.pageSize = 2
	for i := range 20 {
		fake.put("sha256/"+imageValue+"/"+strings.Repeat(string(rune('a'+i)), 4)+".sigstore.json", []byte("x"))
	}
	s := newS3Store(t, fake, store.S3Config{Limits: store.Limits{MaxObjects: 3}})

	_, err := s.Get(t.Context(), "sha256", imageValue)

	require.ErrorIs(t, err, store.ErrTooManyObjects)
	assert.Equal(t, 2, fake.listCalls, "listing must stop once the limit is passed")
}

func TestS3Store_GetFailsClosed(t *testing.T) {
	t.Run("list error", func(t *testing.T) {
		fake := newFakeS3()
		s := newS3Store(t, fake, store.S3Config{})
		_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())
		require.NoError(t, err)
		fake.listErr = apiError(http.StatusForbidden, "AccessDenied")

		got, err := s.Get(t.Context(), "sha256", imageValue)

		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("read error", func(t *testing.T) {
		fake := newFakeS3()
		s := newS3Store(t, fake, store.S3Config{})
		_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())
		require.NoError(t, err)
		fake.getErr = apiError(http.StatusInternalServerError, "InternalError")

		got, err := s.Get(t.Context(), "sha256", imageValue)

		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("truncated page without token", func(t *testing.T) {
		fake := newFakeS3()
		fake.noToken = true
		fake.pageSize = 1
		s := newS3Store(t, fake, store.S3Config{})
		for _, n := range []string{"a", "b"} {
			_, err := s.Put(t.Context(), []byte(`{"n":"`+n+`"}`), imageSubject())
			require.NoError(t, err)
		}

		got, err := s.Get(t.Context(), "sha256", imageValue)

		require.Error(t, err)
		assert.Nil(t, got)
	})

	t.Run("object deleted after listing", func(t *testing.T) {
		fake := newFakeS3()
		s := newS3Store(t, fake, store.S3Config{})
		_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())
		require.NoError(t, err)
		fake.getBytes = nil
		fake.getErr = apiError(http.StatusNotFound, "NoSuchKey")

		_, err = s.Get(t.Context(), "sha256", imageValue)

		require.Error(t, err, "a missing object is an error, not an empty answer")
	})
}

func TestS3Store_GetRejectsObjectThatGrewAfterListing(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{Limits: store.Limits{MaxObjectSize: 64}})
	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())
	require.NoError(t, err)
	fake.getBytes = func(string, []byte) []byte { return []byte(strings.Repeat("x", 1000)) }

	_, err = s.Get(t.Context(), "sha256", imageValue)

	require.ErrorIs(t, err, store.ErrObjectTooLarge)
}

func TestS3Store_HealthCheck(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{})
	require.NoError(t, s.HealthCheck(t.Context()))

	fake.headErr = errors.New("no such bucket")
	err := s.HealthCheck(t.Context())

	require.Error(t, err)
	assert.Contains(t, err.Error(), testBucket)
}

// The fake hangs until its context ends, so the only way a call returns is the
// store's own timeout firing. A nanosecond timeout would instead race the
// platform's timer resolution, and lose on Windows.
func TestS3Store_TimeoutBoundsOperations(t *testing.T) {
	fake := newFakeS3()
	fake.hang = true
	s := newS3Store(t, fake, store.S3Config{Timeout: shortTimeout})

	_, err := s.Get(t.Context(), "sha256", imageValue)
	require.ErrorIs(t, err, context.DeadlineExceeded, "a Get that cannot finish gives up at the timeout")

	_, err = s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())
	require.ErrorIs(t, err, context.DeadlineExceeded, "so does a Put")
	assert.Empty(t, fake.keys(), "a write that timed out stored nothing")
}
