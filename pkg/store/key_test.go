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
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/intoto"
)

const (
	commitSHA = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	imageSHA  = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
)

func TestNewKey(t *testing.T) {
	tests := []struct {
		name      string
		algorithm string
		value     string
		wantErr   bool
	}{
		{"sha256", "sha256", imageSHA, false},
		{"gitCommit", "gitCommit", commitSHA, false},
		{"gitTree", "gitTree", commitSHA, false},
		{"sha512 length", "sha256", strings.Repeat("ab", 64), false},
		{"unknown algorithm", "md5", commitSHA, true},
		{"sha1 is not a key", "sha1", commitSHA, true},
		{"algorithm is case sensitive", "GitCommit", commitSHA, true},
		{"empty algorithm", "", commitSHA, true},
		{"uppercase hex", "sha256", strings.ToUpper(imageSHA), true},
		{"non hex", "sha256", strings.Repeat("g", 64), true},
		{"too short", "sha256", "abc", true},
		{"too long", "sha256", strings.Repeat("a", 129), true},
		{"empty value", "sha256", "", true},
		{"path traversal", "sha256", "../../etc/passwd", true},
		{"slash in value", "sha256", "ab/" + strings.Repeat("c", 20), true},
		{"slash in algorithm", "sha256/../x", commitSHA, true},
		{"trailing newline", "sha256", imageSHA + "\n", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := NewKey(tt.algorithm, tt.value)
			if tt.wantErr {
				require.ErrorIs(t, err, ErrInvalidKey)
				assert.Equal(t, Key{}, k)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.algorithm, k.Algorithm)
		})
	}
}

func TestKey_PrefixAndObjectName(t *testing.T) {
	k, err := NewKey("gitCommit", commitSHA)
	require.NoError(t, err)

	assert.Equal(t, "gitCommit/"+commitSHA+"/", k.Prefix())
	assert.Equal(t, "gitCommit:"+commitSHA, k.String())

	bundle := []byte(`{"bundle":true}`)
	digest := BundleDigest(bundle)
	assert.Len(t, digest, 64)
	assert.Equal(t, k.Prefix()+digest+".sigstore.json", k.ObjectNameFor(bundle))
	assert.Equal(t, k.ObjectNameFor(bundle), k.ObjectName(digest))
}

func TestKey_PrefixDoesNotMatchLongerValue(t *testing.T) {
	short := Key{Algorithm: "sha256", Value: strings.Repeat("a", 16)}
	long := Key{Algorithm: "sha256", Value: strings.Repeat("a", 32)}

	assert.False(t, strings.HasPrefix(long.ObjectName(strings.Repeat("0", 64)), short.Prefix()))
}

func TestKeysFromSubjects(t *testing.T) {
	subjects := []intoto.Subject{
		{Name: "git+repo@c1", Digest: map[string]string{"sha1": commitSHA, "gitCommit": commitSHA}},
		{Name: "image", Digest: map[string]string{"sha256": imageSHA}},
		{Name: "image-again", Digest: map[string]string{"sha256": imageSHA}},
		{Name: "run", Digest: map[string]string{"run_id": "12345", "run_attempt": "1", "sha1": commitSHA}},
		{Name: "bad", Digest: map[string]string{"sha256": "NOT-HEX"}},
	}

	keys, err := KeysFromSubjects(subjects)

	require.NoError(t, err)
	assert.Equal(t, []Key{
		{Algorithm: "gitCommit", Value: commitSHA},
		{Algorithm: "sha256", Value: imageSHA},
	}, keys)
}

func TestKeysFromSubjects_NoUsableSubject(t *testing.T) {
	tests := map[string][]intoto.Subject{
		"nil":       nil,
		"sha1 only": {{Name: "git", Digest: map[string]string{"sha1": commitSHA}}},
		"no digest": {{Name: "x"}},
		"workflow run": {{Name: "run", Digest: map[string]string{
			"run_id": "1", "run_attempt": "1", "sha1": commitSHA,
		}}},
	}
	for name, subjects := range tests {
		t.Run(name, func(t *testing.T) {
			keys, err := KeysFromSubjects(subjects)
			require.ErrorIs(t, err, ErrNoSubjects)
			assert.Nil(t, keys)
		})
	}
}

func TestCheckPut(t *testing.T) {
	subjects := []intoto.Subject{{Digest: map[string]string{"sha256": imageSHA}}}

	t.Run("ok", func(t *testing.T) {
		keys, err := CheckPut([]byte("bundle"), subjects, Limits{})
		require.NoError(t, err)
		assert.Len(t, keys, 1)
	})
	t.Run("empty bundle", func(t *testing.T) {
		_, err := CheckPut(nil, subjects, Limits{})
		require.ErrorIs(t, err, ErrEmptyBundle)
	})
	t.Run("too large", func(t *testing.T) {
		_, err := CheckPut([]byte("0123456789"), subjects, Limits{MaxObjectSize: 5})
		require.ErrorIs(t, err, ErrObjectTooLarge)
	})
	t.Run("no subjects", func(t *testing.T) {
		_, err := CheckPut([]byte("bundle"), nil, Limits{})
		require.ErrorIs(t, err, ErrNoSubjects)
	})
}

func TestVerifiedBundles(t *testing.T) {
	k := Key{Algorithm: "sha256", Value: imageSHA}
	good1 := []byte(`{"n":1}`)
	good2 := []byte(`{"n":2}`)
	tampered := []byte(`{"n":"tampered"}`)

	objects := []Object{
		{Name: k.ObjectNameFor(good2), Data: good2},
		{Name: k.ObjectNameFor(good1), Data: good1},
		{Name: k.ObjectNameFor(good1), Data: good1},                    // duplicate
		{Name: k.ObjectName(BundleDigest(good1)), Data: tampered},      // bytes do not match key
		{Name: k.Prefix() + "not-a-digest.sigstore.json", Data: good1}, // malformed name
		{Name: k.Prefix() + BundleDigest(good1), Data: good1},          // missing suffix
		{Name: k.Prefix() + strings.ToUpper(BundleDigest(good1)) + ObjectSuffix, Data: good1},
	}

	bundles, dropped := VerifiedBundles(objects)

	assert.Equal(t, 4, dropped)
	require.Len(t, bundles, 2)
	assert.ElementsMatch(t, [][]byte{good1, good2}, bundles)
}

func TestVerifiedBundles_OrderIsDeterministic(t *testing.T) {
	k := Key{Algorithm: "sha256", Value: imageSHA}
	var objects []Object
	for _, s := range []string{"a", "b", "c", "d"} {
		objects = append(objects, Object{Name: k.ObjectNameFor([]byte(s)), Data: []byte(s)})
	}
	first, _ := VerifiedBundles(objects)
	for i, j := 0, len(objects)-1; i < j; i, j = i+1, j-1 {
		objects[i], objects[j] = objects[j], objects[i]
	}
	second, _ := VerifiedBundles(objects)

	assert.Equal(t, first, second)
}

func TestVerifiedBundles_Empty(t *testing.T) {
	bundles, dropped := VerifiedBundles(nil)

	assert.NotNil(t, bundles)
	assert.Empty(t, bundles)
	assert.Zero(t, dropped)
}

func TestValidatePrefix(t *testing.T) {
	for _, ok := range []string{"", "attestations", "a/b", "/a/b/", "team-1/prod"} {
		require.NoError(t, ValidatePrefix(ok), ok)
	}
	for _, bad := range []string{"..", "a/../b", "a//b", "./a", `a\b`, "a\x00b"} {
		require.ErrorIs(t, ValidatePrefix(bad), ErrInvalidKey, bad)
	}
}

func TestJoinPrefix(t *testing.T) {
	assert.Equal(t, "x/y.json", JoinPrefix("", "x/y.json"))
	assert.Equal(t, "p/x/y.json", JoinPrefix("p", "x/y.json"))
	assert.Equal(t, "p/q/x/y.json", JoinPrefix("/p/q/", "x/y.json"))
	assert.Equal(t, "p/x/", JoinPrefix("p", "x/"), "a trailing slash must survive")
	assert.Equal(t, "x/", JoinPrefix("", "x/"))
}

func TestLimits_WithDefaults(t *testing.T) {
	assert.Equal(t, DefaultLimits(), Limits{}.WithDefaults())
	assert.Equal(t, Limits{MaxObjects: 3, MaxObjectSize: 9}, Limits{MaxObjects: 3, MaxObjectSize: 9}.WithDefaults())
}

func TestAlgorithms_ReturnsCopy(t *testing.T) {
	a := Algorithms()
	a[0] = "tampered"

	assert.Equal(t, "sha256", Algorithms()[0])
	assert.ElementsMatch(t, []string{"sha256", "gitCommit", "gitTree"}, Algorithms())
}

func TestFilterSubjects(t *testing.T) {
	subjects := []intoto.Subject{
		{Name: "git", Digest: map[string]string{"gitCommit": commitSHA, "sha1": commitSHA, "sha256": imageSHA}},
		{Name: "image", Digest: map[string]string{"sha256": imageSHA}},
		{Name: "run", Digest: map[string]string{"run_id": "1"}},
	}

	t.Run("no names leaves them as they are", func(t *testing.T) {
		assert.Equal(t, subjects, FilterSubjects(subjects, nil))
		assert.Equal(t, subjects, FilterSubjects(subjects, []string{}))
	})

	t.Run("keeps only the digests asked for", func(t *testing.T) {
		got := FilterSubjects(subjects, []string{"gitCommit"})

		require.Len(t, got, 1, "a subject left with no digest is dropped")
		assert.Equal(t, "git", got[0].Name, "the name is kept")
		assert.Equal(t, map[string]string{"gitCommit": commitSHA}, got[0].Digest)
	})

	t.Run("several names", func(t *testing.T) {
		got := FilterSubjects(subjects, []string{"sha256", "gitCommit"})

		require.Len(t, got, 2)
		assert.Equal(t, map[string]string{"gitCommit": commitSHA, "sha256": imageSHA}, got[0].Digest)
		assert.Equal(t, map[string]string{"sha256": imageSHA}, got[1].Digest)
	})

	t.Run("a name nothing carries leaves nothing, so Put refuses it", func(t *testing.T) {
		got := FilterSubjects(subjects, []string{"gitTree"})

		assert.Empty(t, got)
		_, err := KeysFromSubjects(got)
		require.ErrorIs(t, err, ErrNoSubjects)
	})

	t.Run("a name that is not a key is filtered like any other", func(t *testing.T) {
		got := FilterSubjects(subjects, []string{"sha1"})

		require.Len(t, got, 1)
		assert.Equal(t, map[string]string{"sha1": commitSHA}, got[0].Digest, "validity is KeysFromSubjects' job, not the filter's")
	})

	t.Run("the input is never modified", func(t *testing.T) {
		_ = FilterSubjects(subjects, []string{"gitCommit"})

		assert.Len(t, subjects[0].Digest, 3)
		assert.Len(t, subjects, 3)
	})
}
