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

// Package storetest holds the contract test suite every store.Store
// implementation must pass. Run it from the implementation's own tests.
package storetest

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/store"
)

const (
	commitSHA = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	treeSHA   = "7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e"
	imageSHA  = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
)

// Harness connects the suite to one implementation.
type Harness struct {
	// New returns an empty store that enforces the given limits.
	New func(t *testing.T, limits store.Limits) store.Store

	// Inject writes data under key's prefix with the given file or object name,
	// bypassing Put. It lets the suite plant junk that Put would never write.
	Inject func(t *testing.T, s store.Store, key store.Key, name string, data []byte)
}

func imageSubjects() []intoto.Subject {
	return []intoto.Subject{{Name: "image", Digest: map[string]string{"sha256": imageSHA}}}
}

func get(t *testing.T, s store.Store, algorithm, value string) [][]byte {
	t.Helper()
	bundles, err := s.Get(context.Background(), algorithm, value)
	require.NoError(t, err)
	return bundles
}

// Run runs the contract suite against h.
func Run(t *testing.T, h Harness) {
	t.Helper()
	cases := map[string]func(*testing.T, Harness){
		"RoundTripIsVerbatim":           roundTripIsVerbatim,
		"RepeatedPutIsNoOp":             repeatedPutIsNoOp,
		"MultiSubjectReadableUnderEach": multiSubjectReadableUnderEach,
		"DifferentBundlesSameKey":       differentBundlesSameKey,
		"UnknownKeyReturnsEmpty":        unknownKeyReturnsEmpty,
		"InvalidKeyRejected":            invalidKeyRejected,
		"PutRejectsBadInput":            putRejectsBadInput,
		"PutIgnoresUnusableDigests":     putIgnoresUnusableDigests,
		"PrefixDoesNotMatchLongerValue": prefixDoesNotMatchLongerValue,
		"MismatchedObjectDropped":       mismatchedObjectDropped,
		"OverLimitPrefixErrors":         overLimitPrefixErrors,
		"OversizedObjectErrors":         oversizedObjectErrors,
		"CanceledContextFails":          canceledContextFails,
		"ConcurrentIdenticalPuts":       concurrentIdenticalPuts,
		"HealthCheckAfterPut":           healthCheckAfterPut,
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) { fn(t, h) })
	}
}

func roundTripIsVerbatim(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	bundle := []byte("{\n  \"mediaType\":  \"application/vnd.dev.sigstore.bundle.v0.3+json\"\n}\n")

	result, err := s.Put(context.Background(), bundle, imageSubjects())

	require.NoError(t, err)
	require.Len(t, result.Objects, 1)
	assert.Equal(t, store.Key{Algorithm: "sha256", Value: imageSHA}, result.Objects[0].Key)
	assert.NotEmpty(t, result.Objects[0].Location)
	assert.False(t, result.Objects[0].Existed)
	assert.False(t, result.Timestamp.IsZero())

	got := get(t, s, "sha256", imageSHA)
	require.Len(t, got, 1)
	assert.True(t, bytes.Equal(bundle, got[0]), "bundle bytes must be returned exactly as written")
}

func repeatedPutIsNoOp(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	bundle := []byte(`{"n":1}`)

	first, err := s.Put(context.Background(), bundle, imageSubjects())
	require.NoError(t, err)
	second, err := s.Put(context.Background(), bundle, imageSubjects())

	require.NoError(t, err)
	assert.False(t, first.Objects[0].Existed)
	assert.True(t, second.Objects[0].Existed)
	assert.Equal(t, first.Objects[0].Location, second.Objects[0].Location)
	assert.Len(t, get(t, s, "sha256", imageSHA), 1)
}

func multiSubjectReadableUnderEach(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	bundle := []byte(`{"multi":true}`)
	subjects := []intoto.Subject{
		{Name: "git", Digest: map[string]string{"gitCommit": commitSHA, "sha1": commitSHA}},
		{Name: "tree", Digest: map[string]string{"gitTree": treeSHA}},
		{Name: "image", Digest: map[string]string{"sha256": imageSHA}},
	}

	result, err := s.Put(context.Background(), bundle, subjects)

	require.NoError(t, err)
	assert.Len(t, result.Objects, 3, "one object per usable subject digest; sha1 is not a key")
	for _, k := range []store.Key{
		{Algorithm: "gitCommit", Value: commitSHA},
		{Algorithm: "gitTree", Value: treeSHA},
		{Algorithm: "sha256", Value: imageSHA},
	} {
		got := get(t, s, k.Algorithm, k.Value)
		require.Len(t, got, 1, k.String())
		assert.Equal(t, bundle, got[0], k.String())
	}
	assert.Empty(t, get(t, s, "sha256", commitSHA), "the same value under another algorithm is a different key")
}

func differentBundlesSameKey(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	a, b := []byte(`{"predicate":"provenance"}`), []byte(`{"predicate":"sbom"}`)

	_, err := s.Put(context.Background(), a, imageSubjects())
	require.NoError(t, err)
	_, err = s.Put(context.Background(), b, imageSubjects())
	require.NoError(t, err)

	assert.ElementsMatch(t, [][]byte{a, b}, get(t, s, "sha256", imageSHA))
}

func unknownKeyReturnsEmpty(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})

	got, err := s.Get(context.Background(), "sha256", imageSHA)

	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func invalidKeyRejected(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	cases := []struct{ algorithm, value string }{
		{"md5", imageSHA},
		{"sha1", commitSHA},
		{"sha256", "../../etc/passwd"},
		{"sha256", strings.ToUpper(imageSHA)},
		{"sha256", ""},
		{"", imageSHA},
		{"../sha256", imageSHA},
		{"sha256", imageSHA + "/.."},
	}
	for _, c := range cases {
		got, err := s.Get(context.Background(), c.algorithm, c.value)

		require.ErrorIs(t, err, store.ErrInvalidKey, "%q %q", c.algorithm, c.value)
		assert.Nil(t, got)
	}
}

func putRejectsBadInput(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{MaxObjectSize: 16})
	ctx := context.Background()

	_, err := s.Put(ctx, nil, imageSubjects())
	require.ErrorIs(t, err, store.ErrEmptyBundle)

	_, err = s.Put(ctx, []byte(`{"n":1}`), nil)
	require.ErrorIs(t, err, store.ErrNoSubjects)

	_, err = s.Put(ctx, []byte(strings.Repeat("x", 17)), imageSubjects())
	require.ErrorIs(t, err, store.ErrObjectTooLarge)

	assert.Empty(t, get(t, s, "sha256", imageSHA), "a rejected Put must write nothing")
}

func putIgnoresUnusableDigests(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	subjects := []intoto.Subject{
		{Name: "run", Digest: map[string]string{"run_id": "1", "run_attempt": "1", "sha1": commitSHA}},
	}

	_, err := s.Put(context.Background(), []byte(`{"n":1}`), subjects)

	require.ErrorIs(t, err, store.ErrNoSubjects)
}

func prefixDoesNotMatchLongerValue(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	short := strings.Repeat("ab", 8)
	long := short + strings.Repeat("cd", 8)

	_, err := s.Put(context.Background(), []byte(`{"n":"long"}`),
		[]intoto.Subject{{Digest: map[string]string{"sha256": long}}})
	require.NoError(t, err)

	assert.Empty(t, get(t, s, "sha256", short))
	assert.Len(t, get(t, s, "sha256", long), 1)
}

func mismatchedObjectDropped(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	real := []byte(`{"real":true}`)
	_, err := s.Put(context.Background(), real, imageSubjects())
	require.NoError(t, err)

	junk := []byte(`{"junk":true}`)
	h.Inject(t, s, key, store.BundleDigest(real[:5])+store.ObjectSuffix, junk)
	h.Inject(t, s, key, "not-a-digest"+store.ObjectSuffix, junk)
	h.Inject(t, s, key, store.BundleDigest(junk), junk)

	got := get(t, s, "sha256", imageSHA)

	require.Len(t, got, 1, "objects whose bytes do not match their key must be dropped")
	assert.Equal(t, real, got[0])
}

func overLimitPrefixErrors(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{MaxObjects: 3})
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	for i := range 4 {
		data := fmt.Appendf(nil, `{"n":%d}`, i)
		h.Inject(t, s, key, store.BundleDigest(data)+store.ObjectSuffix, data)
	}

	got, err := s.Get(context.Background(), "sha256", imageSHA)

	require.ErrorIs(t, err, store.ErrTooManyObjects)
	assert.Nil(t, got, "an over-limit prefix must not return a partial answer")
}

func oversizedObjectErrors(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{MaxObjectSize: 32})
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	_, err := s.Put(context.Background(), []byte(`{"ok":1}`), imageSubjects())
	require.NoError(t, err)
	big := []byte(strings.Repeat("x", 64))
	h.Inject(t, s, key, store.BundleDigest(big)+store.ObjectSuffix, big)

	got, err := s.Get(context.Background(), "sha256", imageSHA)

	require.ErrorIs(t, err, store.ErrObjectTooLarge)
	assert.Nil(t, got)
}

func canceledContextFails(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := s.Get(ctx, "sha256", imageSHA)
	require.Error(t, err)

	_, err = s.Put(ctx, []byte(`{"n":1}`), imageSubjects())
	require.Error(t, err)

	assert.Empty(t, get(t, s, "sha256", imageSHA))
}

func concurrentIdenticalPuts(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	bundle := []byte(`{"race":true}`)

	const writers = 16
	created := make(chan bool, writers)
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			result, err := s.Put(context.Background(), bundle, imageSubjects())
			if assert.NoError(t, err) {
				created <- !result.Objects[0].Existed
			}
		})
	}
	wg.Wait()
	close(created)

	creators := 0
	for c := range created {
		if c {
			creators++
		}
	}
	assert.Equal(t, 1, creators, "exactly one writer creates the object")
	assert.Equal(t, [][]byte{bundle}, get(t, s, "sha256", imageSHA))
}

func healthCheckAfterPut(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{})
	_, err := s.Put(context.Background(), []byte(`{"n":1}`), imageSubjects())
	require.NoError(t, err)

	assert.NoError(t, s.HealthCheck(context.Background()))
}
