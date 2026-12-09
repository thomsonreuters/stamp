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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/store"
)

const (
	// smallSizeLimit is a size limit small enough to exceed with a short bundle.
	smallSizeLimit = 16

	// hexRepeats builds digest values of a valid, short and long length.
	hexRepeats = 8

	// sha256HexLength is the length of a hex SHA-256, and so of a bundle digest.
	sha256HexLength = 64

	// half is the share of repeated writes in countersTotals: one in two.
	half = 0.5

	// rateTolerance is how far a computed rate may be from the expected one.
	rateTolerance = 0.0001

	commitSHA = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	treeSHA   = "7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e"
	imageSHA  = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
)

// Harness connects the suite to one implementation.
type Harness struct {
	// New returns an empty store that enforces the given limits and reports
	// metrics events to obs, which may be nil.
	New func(t *testing.T, limits store.Limits, obs store.Observer) store.Store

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

// cases lists every contract case by name. A case function that is not listed
// here never runs, so TestEveryCaseIsRegistered checks the list against the
// source.
func cases() map[string]func(*testing.T, Harness) {
	return map[string]func(*testing.T, Harness){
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
		"ObserverSeesWrites":            observerSeesWrites,
		"ObserverSeesGet":               observerSeesGet,
		"ObserverSeesLimitError":        observerSeesLimitError,
		"ObserverSeesInvalidKey":        observerSeesInvalidKey,
		"CountersTotals":                countersTotals,
		"PutAcceptsHints":               putAcceptsHints,
	}
}

// Run runs the contract suite against h.
func Run(t *testing.T, h Harness) {
	t.Helper()
	for name, fn := range cases() {
		t.Run(name, func(t *testing.T) { fn(t, h) })
	}
}

func roundTripIsVerbatim(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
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
	s := h.New(t, store.Limits{}, nil)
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
	s := h.New(t, store.Limits{}, nil)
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
	s := h.New(t, store.Limits{}, nil)
	a, b := []byte(`{"predicate":"provenance"}`), []byte(`{"predicate":"sbom"}`)

	_, err := s.Put(context.Background(), a, imageSubjects())
	require.NoError(t, err)
	_, err = s.Put(context.Background(), b, imageSubjects())
	require.NoError(t, err)

	assert.ElementsMatch(t, [][]byte{a, b}, get(t, s, "sha256", imageSHA))
}

func unknownKeyReturnsEmpty(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)

	got, err := s.Get(context.Background(), "sha256", imageSHA)

	require.NoError(t, err)
	assert.NotNil(t, got)
	assert.Empty(t, got)
}

func invalidKeyRejected(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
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
	s := h.New(t, store.Limits{MaxObjectSize: smallSizeLimit}, nil)
	ctx := context.Background()

	_, err := s.Put(ctx, nil, imageSubjects())
	require.ErrorIs(t, err, store.ErrEmptyBundle)

	_, err = s.Put(ctx, []byte(`{"n":1}`), nil)
	require.ErrorIs(t, err, store.ErrNoSubjects)

	_, err = s.Put(ctx, []byte(strings.Repeat("x", smallSizeLimit+1)), imageSubjects())
	require.ErrorIs(t, err, store.ErrObjectTooLarge)

	assert.Empty(t, get(t, s, "sha256", imageSHA), "a rejected Put must write nothing")
}

func putIgnoresUnusableDigests(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
	subjects := []intoto.Subject{
		{Name: "run", Digest: map[string]string{"run_id": "1", "run_attempt": "1", "sha1": commitSHA}},
	}

	_, err := s.Put(context.Background(), []byte(`{"n":1}`), subjects)

	require.ErrorIs(t, err, store.ErrNoSubjects)
}

func prefixDoesNotMatchLongerValue(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
	short := strings.Repeat("ab", hexRepeats)
	long := short + strings.Repeat("cd", hexRepeats)

	_, err := s.Put(context.Background(), []byte(`{"n":"long"}`),
		[]intoto.Subject{{Digest: map[string]string{"sha256": long}}})
	require.NoError(t, err)

	assert.Empty(t, get(t, s, "sha256", short))
	assert.Len(t, get(t, s, "sha256", long), 1)
}

func mismatchedObjectDropped(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	signed := []byte(`{"real":true}`)
	_, err := s.Put(context.Background(), signed, imageSubjects())
	require.NoError(t, err)

	junk := []byte(`{"junk":true}`)
	h.Inject(t, s, key, store.BundleDigest(signed[:5])+store.ObjectSuffix, junk)
	h.Inject(t, s, key, "not-a-digest"+store.ObjectSuffix, junk)
	h.Inject(t, s, key, store.BundleDigest(junk), junk)

	got := get(t, s, "sha256", imageSHA)

	require.Len(t, got, 1, "objects whose bytes do not match their key must be dropped")
	assert.Equal(t, signed, got[0])
}

func overLimitPrefixErrors(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{MaxObjects: 3}, nil)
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
	s := h.New(t, store.Limits{MaxObjectSize: 32}, nil)
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	_, err := s.Put(context.Background(), []byte(`{"ok":1}`), imageSubjects())
	require.NoError(t, err)
	big := []byte(strings.Repeat("x", 2*sha256HexLength))
	h.Inject(t, s, key, store.BundleDigest(big)+store.ObjectSuffix, big)

	got, err := s.Get(context.Background(), "sha256", imageSHA)

	require.ErrorIs(t, err, store.ErrObjectTooLarge)
	assert.Nil(t, got)
}

func canceledContextFails(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	_, err := s.Get(ctx, "sha256", imageSHA)
	require.Error(t, err)

	_, err = s.Put(ctx, []byte(`{"n":1}`), imageSubjects())
	require.Error(t, err)

	assert.Empty(t, get(t, s, "sha256", imageSHA))
}

func concurrentIdenticalPuts(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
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
	s := h.New(t, store.Limits{}, nil)
	_, err := s.Put(context.Background(), []byte(`{"n":1}`), imageSubjects())
	require.NoError(t, err)

	assert.NoError(t, s.HealthCheck(context.Background()))
}

// recorder keeps every event it is given.
type recorder struct {
	mu     sync.Mutex
	lists  []store.ListEvent
	reads  []store.ReadEvent
	gets   []store.GetEvent
	writes []store.WriteEvent
}

func (r *recorder) ObserveList(e store.ListEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lists = append(r.lists, e)
}

func (r *recorder) ObserveRead(e store.ReadEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.reads = append(r.reads, e)
}

func (r *recorder) ObserveGet(e store.GetEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.gets = append(r.gets, e)
}

func (r *recorder) ObserveWrite(e store.WriteEvent) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.writes = append(r.writes, e)
}

func observerSeesWrites(t *testing.T, h Harness) {
	rec := &recorder{}
	s := h.New(t, store.Limits{}, rec)
	bundle := []byte(`{"n":1}`)

	_, err := s.Put(context.Background(), bundle, imageSubjects())
	require.NoError(t, err)
	_, err = s.Put(context.Background(), bundle, imageSubjects())
	require.NoError(t, err)

	require.Len(t, rec.writes, 2)
	assert.Equal(t, store.WriteCreated, rec.writes[0].Outcome)
	assert.Equal(t, store.WriteExisted, rec.writes[1].Outcome, "a repeat write is reported as already stored")
	for _, w := range rec.writes {
		assert.Equal(t, store.Key{Algorithm: "sha256", Value: imageSHA}, w.Key)
		require.NoError(t, w.Err)
		assert.Equal(t, 1, w.Attempts)
		assert.GreaterOrEqual(t, w.Duration, time.Duration(0))
	}
}

func observerSeesGet(t *testing.T, h Harness) {
	rec := &recorder{}
	s := h.New(t, store.Limits{}, rec)
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	for _, n := range []string{"a", "b"} {
		_, err := s.Put(context.Background(), []byte(`{"n":"`+n+`"}`), imageSubjects())
		require.NoError(t, err)
	}
	junk := []byte(`{"junk":true}`)
	h.Inject(t, s, key, strings.Repeat("0", sha256HexLength)+store.ObjectSuffix, junk)

	got := get(t, s, "sha256", imageSHA)

	require.Len(t, got, 2)
	require.Len(t, rec.gets, 1)
	assert.Equal(t, key, rec.gets[0].Key)
	assert.Equal(t, 2, rec.gets[0].Returned)
	assert.Equal(t, 1, rec.gets[0].Dropped, "the object that fails the digest check is counted")
	require.NoError(t, rec.gets[0].Err)
	assert.GreaterOrEqual(t, rec.gets[0].Duration, time.Duration(0))

	require.Len(t, rec.lists, 1)
	assert.Equal(t, 3, rec.lists[0].Objects)
	assert.GreaterOrEqual(t, rec.lists[0].Pages, 1)
	require.NoError(t, rec.lists[0].Err)

	require.Len(t, rec.reads, 3, "every listed object is read, including the one later dropped")
	for _, r := range rec.reads {
		require.NoError(t, r.Err)
		assert.Positive(t, r.Bytes)
	}
}

func observerSeesLimitError(t *testing.T, h Harness) {
	rec := &recorder{}
	s := h.New(t, store.Limits{MaxObjects: 1}, rec)
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	for i := range 3 {
		data := fmt.Appendf(nil, `{"n":%d}`, i)
		h.Inject(t, s, key, store.BundleDigest(data)+store.ObjectSuffix, data)
	}

	_, err := s.Get(context.Background(), "sha256", imageSHA)

	require.ErrorIs(t, err, store.ErrTooManyObjects)
	require.Len(t, rec.gets, 1)
	require.ErrorIs(t, rec.gets[0].Err, store.ErrTooManyObjects)
	assert.True(t, store.IsLimitError(rec.gets[0].Err))
	assert.Equal(t, store.ErrorKindTooManyObjects, store.ErrorKind(rec.gets[0].Err))
	assert.Zero(t, rec.gets[0].Returned)
	assert.Empty(t, rec.reads, "an over-limit prefix is refused before any object is read")
}

func observerSeesInvalidKey(t *testing.T, h Harness) {
	rec := &recorder{}
	s := h.New(t, store.Limits{}, rec)

	_, err := s.Get(context.Background(), "sha256", "../etc")

	require.ErrorIs(t, err, store.ErrInvalidKey)
	require.Len(t, rec.gets, 1)
	assert.Equal(t, store.Key{}, rec.gets[0].Key)
	assert.Equal(t, store.ErrorKindInvalidKey, store.ErrorKind(rec.gets[0].Err))
	assert.Empty(t, rec.lists, "an invalid key never reaches the backend")
}

func countersTotals(t *testing.T, h Harness) {
	counters := &store.Counters{}
	s := h.New(t, store.Limits{MaxObjects: 5}, counters)
	key := store.Key{Algorithm: "sha256", Value: imageSHA}
	bundle := []byte(`{"n":1}`)

	_, err := s.Put(context.Background(), bundle, imageSubjects())
	require.NoError(t, err)
	_, err = s.Put(context.Background(), bundle, imageSubjects())
	require.NoError(t, err)
	h.Inject(t, s, key, strings.Repeat("0", sha256HexLength)+store.ObjectSuffix, []byte(`{"junk":true}`))
	_ = get(t, s, "sha256", imageSHA)
	_, err = s.Get(context.Background(), "md5", imageSHA)
	require.Error(t, err)

	snap := counters.Snapshot()

	assert.EqualValues(t, 2, snap.Gets)
	assert.EqualValues(t, 1, snap.GetErrors)
	assert.EqualValues(t, 1, snap.InvalidKeys)
	assert.EqualValues(t, 0, snap.LimitErrors)
	assert.EqualValues(t, 1, snap.ObjectsReturned)
	assert.EqualValues(t, 1, snap.ObjectsDropped)
	assert.EqualValues(t, 1, snap.WritesCreated)
	assert.EqualValues(t, 1, snap.WritesExisted)
	assert.EqualValues(t, 0, snap.WritesFailed)
	assert.InDelta(t, half, snap.ExistedRate(), rateTolerance)
	assert.EqualValues(t, 1, snap.List.Count)
	assert.EqualValues(t, 2, snap.Read.Count)
}

func putAcceptsHints(t *testing.T, h Harness) {
	s := h.New(t, store.Limits{}, nil)
	bundle := []byte(`{"hinted":true}`)
	hints := store.WithMetadata(map[string]string{
		store.MetadataPredicateType: "https://example.com/predicate/v1",
		"bad key":                   "ignored",
		"note":                      "line\nbreak",
	})

	first, err := s.Put(context.Background(), bundle, imageSubjects(), hints)
	require.NoError(t, err, "hints, good or bad, never fail a write")
	again, err := s.Put(context.Background(), bundle, imageSubjects(), store.WithMetadata(map[string]string{store.MetadataPredicateType: "other"}))

	require.NoError(t, err)
	assert.False(t, first.Objects[0].Existed)
	assert.True(t, again.Objects[0].Existed, "different hints do not make a different object")
	got := get(t, s, "sha256", imageSHA)
	require.Len(t, got, 1)
	assert.Equal(t, bundle, got[0], "the bundle is stored exactly as signed, whatever the hints")
}
