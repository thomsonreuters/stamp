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
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/store"
)

const predicateType = "https://github.com/thomsonreuters/stamp/git/v1"

func putMetadata(t *testing.T, fake *fakeS3) map[string]string {
	t.Helper()
	require.NotEmpty(t, fake.puts)
	return fake.puts[len(fake.puts)-1].Metadata
}

func TestS3Store_PutStoresThePredicateTypeAsObjectMetadata(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{})

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject(),
		store.WithMetadata(map[string]string{store.MetadataPredicateType: predicateType}))

	require.NoError(t, err)
	assert.Equal(t, map[string]string{"predicate-type": predicateType}, putMetadata(t, fake))
}

func TestS3Store_PutWithoutOptionsSendsNoMetadata(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{})

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())

	require.NoError(t, err)
	assert.Empty(t, putMetadata(t, fake))
}

func TestS3Store_EveryObjectOfAMultiSubjectWriteCarriesTheHint(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{})

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), multiSubjects(),
		store.WithMetadata(map[string]string{store.MetadataPredicateType: predicateType}))

	require.NoError(t, err)
	require.Len(t, fake.puts, 2)
	for _, in := range fake.puts {
		assert.Equal(t, predicateType, in.Metadata["predicate-type"])
	}
}

// Hints travel as HTTP headers. A hint that cannot be one is dropped, and the
// write goes ahead: a hint must never be the reason an attestation is lost.
func TestS3Store_UnsafeMetadataIsDroppedButTheWriteSucceeds(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]string
		want map[string]string
	}{
		{"a line break would inject a header", map[string]string{"predicate-type": "x\r\nx-amz-acl: public-read"}, nil},
		{"a bare newline", map[string]string{"predicate-type": "a\nb"}, nil},
		{"a control character", map[string]string{"predicate-type": "a\x00b"}, nil},
		{"non-ASCII, which S3 would reject", map[string]string{"predicate-type": "café"}, nil},
		{"an empty value", map[string]string{"predicate-type": "   "}, nil},
		{"an uppercase key", map[string]string{"Predicate-Type": "x"}, nil},
		{"a key with a space", map[string]string{"predicate type": "x"}, nil},
		{"a key that could be another header", map[string]string{"x-amz-acl\r\nx": "x"}, nil},
		{"an empty key", map[string]string{"": "x"}, nil},
		{"a key that is too long", map[string]string{strings.Repeat("a", 65): "x"}, nil},
		{"the bad entry goes, the good one stays", map[string]string{"predicate-type": predicateType, "note": "a\nb"},
			map[string]string{"predicate-type": predicateType}},
		{"surrounding whitespace is trimmed", map[string]string{"predicate-type": "  " + predicateType + " "},
			map[string]string{"predicate-type": predicateType}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := newFakeS3()
			s := newS3Store(t, fake, store.S3Config{})

			_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject(), store.WithMetadata(tt.in))

			require.NoError(t, err, "a bad hint must not fail the write")
			assert.Equal(t, tt.want, nilIfEmpty(putMetadata(t, fake)))
			assert.Len(t, fake.keys(), 1, "the bundle is stored regardless")
		})
	}
}

func nilIfEmpty(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	return m
}

func TestS3Store_MetadataStaysWithinTheS3Limit(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{})
	in := map[string]string{}
	for _, key := range []string{"a-first", "b-second", "c-third", "d-fourth"} {
		in[key] = strings.Repeat("x", 700)
	}

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject(), store.WithMetadata(in))

	require.NoError(t, err)
	got := putMetadata(t, fake)
	size := 0
	for k, v := range got {
		size += len(k) + len(v)
	}
	assert.LessOrEqual(t, size, 2048, "S3 refuses user metadata over 2 KB")
	assert.Equal(t, []string{"a-first", "b-second"}, sortedKeys(got), "entries are taken in key order, so the result is stable")
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	for i := range keys {
		for j := i + 1; j < len(keys); j++ {
			if keys[j] < keys[i] {
				keys[i], keys[j] = keys[j], keys[i]
			}
		}
	}
	return keys
}

// A hint is not part of the object's identity: the same bundle is the same
// object whatever it was labelled with, and a later label never replaces it.
func TestS3Store_HintsDoNotChangeWhichObjectIsWritten(t *testing.T) {
	fake := newFakeS3()
	s := newS3Store(t, fake, store.S3Config{})
	bundle := []byte(`{"n":1}`)

	first, err := s.Put(t.Context(), bundle, imageSubject(), store.WithMetadata(map[string]string{"predicate-type": "one"}))
	require.NoError(t, err)
	second, err := s.Put(t.Context(), bundle, imageSubject(), store.WithMetadata(map[string]string{"predicate-type": "two"}))

	require.NoError(t, err)
	assert.False(t, first.Objects[0].Existed)
	assert.True(t, second.Objects[0].Existed, "the same bundle is already stored; the new hint does not replace the object")
	assert.Equal(t, first.Objects[0].Location, second.Objects[0].Location)
	assert.Len(t, fake.keys(), 1)
}

func TestPutMetadata(t *testing.T) {
	assert.Nil(t, store.PutMetadata())
	assert.Equal(t, map[string]string{"a": "1", "b": "2"},
		store.PutMetadata(store.WithMetadata(map[string]string{"a": "1"}), store.WithMetadata(map[string]string{"b": "2"})))
	assert.Equal(t, map[string]string{"a": "later"},
		store.PutMetadata(store.WithMetadata(map[string]string{"a": "earlier"}), store.WithMetadata(map[string]string{"a": "later"})),
		"a later option wins")

	in := map[string]string{"a": "1"}
	got := store.PutMetadata(store.WithMetadata(in))
	got["a"] = "changed"
	assert.Equal(t, "1", in["a"], "the caller's map is copied, not shared")
}

// A dropped hint never fails the write, but it must not vanish without a trace:
// the result names it and says why, and the observer counts it.
func TestS3Store_DroppedHintsAreReported(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]string
		want []store.DroppedHint
	}{
		{"every hint kept", map[string]string{"predicate-type": predicateType}, nil},
		{"no hints", nil, nil},
		{"a predicate type too long for the limit", map[string]string{"predicate-type": "https://x/" + strings.Repeat("a", 2100)},
			[]store.DroppedHint{{Key: "predicate-type", Reason: store.HintDroppedTooLarge}}},
		{"a value that is not ASCII", map[string]string{"predicate-type": "café"},
			[]store.DroppedHint{{Key: "predicate-type", Reason: store.HintDroppedNotASCII}}},
		{"a value with a line break", map[string]string{"predicate-type": "a\r\nb"},
			[]store.DroppedHint{{Key: "predicate-type", Reason: store.HintDroppedNotASCII}}},
		{"a value of only whitespace", map[string]string{"predicate-type": "   "},
			[]store.DroppedHint{{Key: "predicate-type", Reason: store.HintDroppedEmpty}}},
		{"a key that is not a header token", map[string]string{"Predicate Type": "x"},
			[]store.DroppedHint{{Key: "Predicate Type", Reason: store.HintDroppedInvalidKey}}},
		{"the good one is kept, the bad one reported", map[string]string{"predicate-type": predicateType, "note": "é"},
			[]store.DroppedHint{{Key: "note", Reason: store.HintDroppedNotASCII}}},
		{"several, in key order", map[string]string{"b": "é", "a": "  "},
			[]store.DroppedHint{{Key: "a", Reason: store.HintDroppedEmpty}, {Key: "b", Reason: store.HintDroppedNotASCII}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			counters := &store.Counters{}
			s := newS3Store(t, newFakeS3(), store.S3Config{Observer: counters})

			// Two keys: the hints are reported once, not once per key.
			result, err := s.Put(t.Context(), []byte(`{"n":1}`), multiSubjects(), store.WithMetadata(tt.in))

			require.NoError(t, err)
			assert.Equal(t, tt.want, result.DroppedHints)
			assert.EqualValues(t, len(tt.want), counters.Snapshot().HintsDropped)
		})
	}
}

// Hints dropped for size are reported even when the write then fails.
func TestS3Store_DroppedHintsAreCountedOnAFailedWrite(t *testing.T) {
	fake := newFakeS3()
	fake.putErr = func(string, int) error { return errors.New("denied") }
	counters := &store.Counters{}
	s := newS3Store(t, fake, store.S3Config{Observer: counters})

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject(),
		store.WithMetadata(map[string]string{"predicate-type": "é"}))

	require.Error(t, err)
	assert.EqualValues(t, 1, counters.Snapshot().HintsDropped)
}
