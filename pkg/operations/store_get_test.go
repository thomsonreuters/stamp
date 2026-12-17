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

package operations

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/store"
)

// stored puts a bundle in a directory store and returns it.
func stored(t *testing.T, dir string, bundle []byte) {
	t.Helper()
	path := writeFile(t, t.TempDir(), "in.json", bundle)
	op, _ := putOp(map[string]any{flags.StoreDir: dir})
	require.NoError(t, op.Execute(t.Context(), []string{path}))
}

func TestStoreGet_FindsABundleByEachOfItsSubjects(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject())
	stored(t, dir, bundle)

	for _, subject := range []string{"gitCommit:" + commitSHA, "sha256:" + imageSHA} {
		op, printed := getOp(map[string]any{flags.StoreDir: dir, flags.StoreGetSubject: []string{subject}})

		require.NoError(t, op.Validate(), subject)
		require.NoError(t, op.Execute(t.Context()), subject)

		found := op.GetResult().Subjects
		require.Len(t, found, 1)
		assert.Equal(t, subject, found[0].Subject)
		require.Len(t, found[0].Bundles, 1)
		assert.Equal(t, store.BundleDigest(bundle), found[0].Bundles[0].BundleDigest)
		assert.Equal(t, gitPred, found[0].Bundles[0].PredicateType)
		assert.JSONEq(t, string(bundle), string(found[0].Bundles[0].Bundle), "the bundle is inline, and is the same document")
		assert.Contains(t, printed.String(), "Found 1 attestation(s) for 1 subject(s)")
		assert.NotNil(t, dataLine(t, printed))
	}
}

func TestStoreGet_NothingStoredIsReportedNotAnError(t *testing.T) {
	op, printed := getOp(map[string]any{
		flags.StoreDir: t.TempDir(), flags.StoreGetSubject: []string{"gitCommit:" + commitSHA},
	})

	require.NoError(t, op.Execute(t.Context()))

	require.Len(t, op.GetResult().Subjects, 1)
	assert.Empty(t, op.GetResult().Subjects[0].Bundles)
	assert.Contains(t, printed.String(), "gitCommit:"+commitSHA+": no attestations stored")
	assert.Contains(t, printed.String(), "Found 0 attestation(s)")
}

func TestStoreGet_SeveralSubjectsAndTheSameBundleUnderMoreThanOne(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject())
	stored(t, dir, bundle)
	other := bundleFor(t, "https://example.com/other/v1", intoto.Subject{Name: "t", Digest: map[string]string{"gitTree": treeSHA}})
	stored(t, dir, other)
	out := t.TempDir()
	op, _ := getOp(map[string]any{
		flags.StoreDir:          dir,
		flags.StoreGetOutputDir: out,
		flags.StoreGetSubject:   []string{"gitCommit:" + commitSHA, "sha256:" + imageSHA, "gitTree:" + treeSHA, "gitCommit:" + commitSHA},
	})

	require.NoError(t, op.Execute(t.Context()))

	subjects := op.GetResult().Subjects
	require.Len(t, subjects, 3, "a repeated --subject is looked up once")
	assert.Equal(t, "gitCommit:"+commitSHA, subjects[0].Subject, "in the order asked")
	assert.Equal(t, "sha256:"+imageSHA, subjects[1].Subject)
	assert.Equal(t, "gitTree:"+treeSHA, subjects[2].Subject)
	assert.Equal(t, subjects[0].Bundles[0].File, subjects[1].Bundles[0].File, "one bundle under two subjects is one file")

	files, err := os.ReadDir(out)
	require.NoError(t, err)
	assert.Len(t, files, 2, "two distinct bundles, however many subjects name them")
}

func TestStoreGet_OutputDirWritesTheBundlesByteForByte(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject()) // indented JSON: whitespace must survive
	stored(t, dir, bundle)
	out := filepath.Join(t.TempDir(), "evidence", "nested")
	op, printed := getOp(map[string]any{
		flags.StoreDir: dir, flags.StoreGetOutputDir: out, flags.StoreGetSubject: []string{"gitCommit:" + commitSHA},
	})

	require.NoError(t, op.Execute(t.Context()))

	file := op.GetResult().Subjects[0].Bundles[0].File
	assert.Equal(t, filepath.Join(out, store.BundleDigest(bundle)+".sigstore.json"), file)
	written, err := os.ReadFile(file)
	require.NoError(t, err)
	assert.Equal(t, bundle, written, "the exact bytes, so the file can be verified")
	assert.Empty(t, op.GetResult().Subjects[0].Bundles[0].Bundle, "the bundle is not printed as well")
	assert.NotContains(t, printed.String(), `"payload"`)
}

func TestStoreGet_OutputDirLeavesAnIdenticalFileAndRefusesADifferentOne(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject())
	stored(t, dir, bundle)
	out := t.TempDir()
	values := map[string]any{flags.StoreDir: dir, flags.StoreGetOutputDir: out, flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}}

	first, _ := getOp(values)
	require.NoError(t, first.Execute(t.Context()))
	again, _ := getOp(values)
	require.NoError(t, again.Execute(t.Context()), "running it again over the same files is fine")

	file := first.GetResult().Subjects[0].Bundles[0].File
	require.NoError(t, os.WriteFile(file, []byte("something else"), 0o644))
	clash, _ := getOp(values)
	err := clash.Execute(t.Context())

	require.Error(t, err)
	assert.Contains(t, err.Error(), "exists with different contents")
	kept, readErr := os.ReadFile(file)
	require.NoError(t, readErr)
	assert.Equal(t, "something else", string(kept), "a file that is in the way is never overwritten")
}

func TestStoreGet_IgnoresObjectsThatDoNotMatchTheirNameAndSaysSo(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject())
	stored(t, dir, bundle)
	prefix := filepath.Join(dir, "gitCommit", commitSHA)
	require.NoError(t, os.WriteFile(filepath.Join(prefix, strings.Repeat("0", 64)+".sigstore.json"), []byte(`{"junk":true}`), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(prefix, "notes.txt"), []byte("hello"), 0o644))
	op, printed := getOp(map[string]any{flags.StoreDir: dir, flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}})

	require.NoError(t, op.Execute(t.Context()))

	assert.Len(t, op.GetResult().Subjects[0].Bundles, 1, "only the real bundle is returned")
	assert.Contains(t, printed.String(), "2 stored object(s) did not match the digest in their name and were ignored")
}

func TestStoreGet_ANonJSONObjectDoesNotBreakTheOthers(t *testing.T) {
	dir := t.TempDir()
	good := bundleFor(t, gitPred, gitSubject())
	stored(t, dir, good)
	// Matches its name, so it passes the digest check, but is not JSON.
	junk := []byte("this is not json")
	prefix := filepath.Join(dir, "gitCommit", commitSHA)
	require.NoError(t, os.WriteFile(filepath.Join(prefix, store.BundleDigest(junk)+".sigstore.json"), junk, 0o644))

	op, printed := getOp(map[string]any{flags.StoreDir: dir, flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}})
	require.NoError(t, op.Execute(t.Context()))

	bundles := op.GetResult().Subjects[0].Bundles
	require.Len(t, bundles, 2)
	var withError, withBundle int
	for _, b := range bundles {
		if b.Error != "" {
			withError++
			assert.Empty(t, b.Bundle)
			assert.Contains(t, b.Error, "--output-dir")
		} else {
			withBundle++
		}
	}
	assert.Equal(t, 1, withError)
	assert.Equal(t, 1, withBundle)
	assert.NotNil(t, dataLine(t, printed), "the output is still valid JSON")

	out := t.TempDir()
	toFiles, _ := getOp(map[string]any{flags.StoreDir: dir, flags.StoreGetOutputDir: out, flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}})
	require.NoError(t, toFiles.Execute(t.Context()))
	written, err := os.ReadFile(filepath.Join(out, store.BundleDigest(junk)+".sigstore.json"))
	require.NoError(t, err)
	assert.Equal(t, junk, written, "--output-dir retrieves it byte for byte")
}

func TestStoreGet_AnOverLimitDigestFailsTheWholeLookupAndWritesNothing(t *testing.T) {
	dir := t.TempDir()
	stored(t, dir, bundleFor(t, gitPred, gitSubject()))
	prefix := filepath.Join(dir, "gitTree", treeSHA)
	require.NoError(t, os.MkdirAll(prefix, 0o755))
	for _, name := range []string{"a", "b", "c"} {
		data := []byte(name)
		require.NoError(t, os.WriteFile(filepath.Join(prefix, store.BundleDigest(data)+".sigstore.json"), data, 0o644))
	}
	out := filepath.Join(t.TempDir(), "evidence")
	op, _ := getOp(map[string]any{
		flags.StoreDir: dir, flags.StoreMaxObjects: 2, flags.StoreGetOutputDir: out,
		flags.StoreGetSubject: []string{"gitCommit:" + commitSHA, "gitTree:" + treeSHA},
	})

	err := op.Execute(t.Context())

	require.ErrorIs(t, err, store.ErrTooManyObjects)
	assert.Contains(t, err.Error(), "gitTree:"+treeSHA)
	assert.Nil(t, op.GetResult(), "a partial answer is not offered")
	_, statErr := os.Stat(out)
	assert.True(t, os.IsNotExist(statErr), "nothing was written for the subject that did answer")
}

func TestStoreGet_AcceptsAnUppercaseHexValue(t *testing.T) {
	dir := t.TempDir()
	stored(t, dir, bundleFor(t, gitPred, gitSubject()))
	op, _ := getOp(map[string]any{flags.StoreDir: dir, flags.StoreGetSubject: []string{"gitCommit:" + strings.ToUpper(commitSHA)}})

	require.NoError(t, op.Validate())
	require.NoError(t, op.Execute(t.Context()))

	assert.Equal(t, "gitCommit:"+commitSHA, op.GetResult().Subjects[0].Subject)
	assert.Len(t, op.GetResult().Subjects[0].Bundles, 1)
}

func TestParseSubject(t *testing.T) {
	key, err := ParseSubject("gitCommit:" + commitSHA)
	require.NoError(t, err)
	assert.Equal(t, store.Key{Algorithm: "gitCommit", Value: commitSHA}, key)

	for _, bad := range []string{
		"", "gitCommit", ":" + commitSHA, "gitCommit:", "sha1:" + commitSHA, "md5:" + commitSHA, "GitCommit:" + commitSHA,
		"gitCommit:abc", "gitCommit:../../etc/passwd", "gitCommit:" + commitSHA + "/..", "gitCommit:zz" + commitSHA[2:],
		"sha256:" + commitSHA + " ", "gitCommit:" + commitSHA + "\n",
	} {
		_, err := ParseSubject(bad)
		require.ErrorIs(t, err, store.ErrInvalidKey, "%q", bad)
	}
}
