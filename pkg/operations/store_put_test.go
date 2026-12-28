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
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/output"
	"github.com/thomsonreuters/stamp/pkg/store"
)

const (
	commitSHA = "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1"
	treeSHA   = "7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e"
	imageSHA  = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
	gitPred   = "https://github.com/thomsonreuters/stamp/git/v1"
)

// gitSubject is what the git attestor emits: the commit under several names.
func gitSubject() intoto.Subject {
	return intoto.Subject{
		Name:   "git+https://example.com/repo@" + commitSHA,
		Digest: map[string]string{"gitCommit": commitSHA, "sha1": commitSHA, "sha256": imageSHA},
	}
}

// bundleFor builds the JSON of a bundle that carries a statement. The signature
// is empty: the store never verifies it.
func bundleFor(t *testing.T, predicate string, subjects ...intoto.Subject) []byte {
	t.Helper()
	statement, err := intoto.NewStatement(predicate, map[string]any{"k": "v"}, subjects)
	require.NoError(t, err)
	payload, err := statement.ToJSON()
	require.NoError(t, err)
	data, err := json.MarshalIndent(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": map[string]any{
			"payloadType": intoto.PayloadType,
			"payload":     base64.StdEncoding.EncodeToString(payload),
			"signatures":  []any{map[string]any{"sig": "AAAA"}},
		},
	}, "", "  ")
	require.NoError(t, err)
	return data
}

func writeFile(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(path, data, 0o644))
	return path
}

// settings builds a configuration from flag values.
func settings(values map[string]any) config.ConfigurationIface {
	v := viper.New()
	for key, value := range values {
		v.Set(key, value)
	}
	return config.NewConfiguration(v)
}

// shown collects what an operation prints.
func shown() (*bytes.Buffer, output.OutputIface) {
	buf := &bytes.Buffer{}
	return buf, output.New(output.WithWriter(buf), output.WithErrorWriter(buf), output.WithNoColor(true))
}

func putOp(values map[string]any) (*StorePutOp, *bytes.Buffer) {
	buf, out := shown()
	return NewStorePutOp(settings(values), logger.NewNoop(), out), buf
}

func getOp(values map[string]any) (*StoreGetOp, *bytes.Buffer) {
	buf, out := shown()
	return NewStoreGetOp(settings(values), logger.NewNoop(), out), buf
}

// dataLine returns the JSON document the operation printed, if any.
func dataLine(t *testing.T, printed *bytes.Buffer) map[string]any {
	t.Helper()
	for line := range strings.SplitSeq(printed.String(), "\n") {
		if strings.HasPrefix(line, "{") {
			var doc map[string]any
			require.NoError(t, json.Unmarshal([]byte(line), &doc), "the data line is valid JSON: %.100q", line)
			return doc
		}
	}
	return nil
}

func objectsOf(t *testing.T, dir string, alg, value string) [][]byte {
	t.Helper()
	fileStore, err := store.NewFileStore(store.FileConfig{Root: dir})
	require.NoError(t, err)
	got, err := fileStore.Get(t.Context(), alg, value)
	require.NoError(t, err)
	return got
}

func TestStorePut_StoresABundleUnderEachUsableSubject(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject())
	path := writeFile(t, t.TempDir(), "bundle.sigstore.json", bundle)
	op, printed := putOp(map[string]any{flags.StoreDir: dir})

	require.NoError(t, op.Validate([]string{path}))
	require.NoError(t, op.Execute(t.Context(), []string{path}))

	got := op.GetResult()
	require.Len(t, got.Bundles, 1)
	assert.Equal(t, store.BundleDigest(bundle), got.Bundles[0].BundleDigest)
	assert.Equal(t, gitPred, got.Bundles[0].PredicateType)
	subjects := []string{}
	for _, obj := range got.Bundles[0].Objects {
		subjects = append(subjects, obj.Subject)
		assert.False(t, obj.Existed)
		assert.NotEmpty(t, obj.Location)
	}
	assert.ElementsMatch(t, []string{"gitCommit:" + commitSHA, "sha256:" + imageSHA}, subjects, "sha1 is not a key")

	for _, alg := range [][2]string{{"gitCommit", commitSHA}, {"sha256", imageSHA}} {
		stored := objectsOf(t, dir, alg[0], alg[1])
		require.Len(t, stored, 1)
		assert.Equal(t, bundle, stored[0], "the bundle is stored exactly as given, whitespace included")
	}
	assert.Contains(t, printed.String(), "Stored 1 bundle(s): 2 object(s) written, 0 already stored")
	assert.NotNil(t, dataLine(t, printed), "the result is printed as JSON")
}

func TestStorePut_StoringAgainChangesNothingAndSaysSo(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	values := map[string]any{flags.StoreDir: dir}

	first, _ := putOp(values)
	require.NoError(t, first.Execute(t.Context(), []string{path}))
	second, printed := putOp(values)
	require.NoError(t, second.Execute(t.Context(), []string{path}))

	for _, obj := range second.GetResult().Bundles[0].Objects {
		assert.True(t, obj.Existed)
	}
	assert.Contains(t, printed.String(), "0 object(s) written, 2 already stored")
	assert.Len(t, objectsOf(t, dir, "gitCommit", commitSHA), 1)
}

func TestStorePut_AlgorithmLimitsWhereItWrites(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	op, _ := putOp(map[string]any{flags.StoreDir: dir, flags.StorePutAlgorithm: []string{"gitCommit"}})

	require.NoError(t, op.Execute(t.Context(), []string{path}))

	require.Len(t, op.GetResult().Bundles[0].Objects, 1)
	assert.Equal(t, "gitCommit:"+commitSHA, op.GetResult().Bundles[0].Objects[0].Subject)
	assert.Len(t, objectsOf(t, dir, "gitCommit", commitSHA), 1)
	assert.Empty(t, objectsOf(t, dir, "sha256", imageSHA), "nothing is written under a digest name that was not asked for")
}

func TestStorePut_AlgorithmThatMatchesNothingIsAnErrorNotASilentSkip(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	op, _ := putOp(map[string]any{flags.StoreDir: dir, flags.StorePutAlgorithm: []string{"gitTree"}})

	err := op.Execute(t.Context(), []string{path})

	require.ErrorIs(t, err, store.ErrNoSubjects)
	assert.Empty(t, objectsOf(t, dir, "gitCommit", commitSHA))
}

func TestStorePut_ABundleWithOnlyUnusableDigestsIsRejected(t *testing.T) {
	dir := t.TempDir()
	only := intoto.Subject{Name: "run", Digest: map[string]string{"sha1": commitSHA, "run_id": "1"}}
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, only))
	op, _ := putOp(map[string]any{flags.StoreDir: dir})

	err := op.Execute(t.Context(), []string{path})

	require.ErrorIs(t, err, store.ErrNoSubjects)
	assert.Contains(t, err.Error(), "failed to store")
}

func TestStorePut_RejectsWhatIsNotAnAttestationBundle(t *testing.T) {
	inputs := map[string][]byte{
		"plain text":                    []byte("hello"),
		"empty file":                    {},
		"JSON that is not a bundle":     []byte(`{"a":1}`),
		"a bundle that signs a message": []byte(`{"messageSignature":{"signature":"AAAA"}}`),
		"a bundle with another payload": []byte(`{"dsseEnvelope":{"payloadType":"text/plain","payload":"aGk="}}`),
	}
	for name, data := range inputs {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeFile(t, t.TempDir(), "x.json", data)
			op, _ := putOp(map[string]any{flags.StoreDir: dir})

			err := op.Execute(t.Context(), []string{path})

			require.Error(t, err)
			assert.Contains(t, err.Error(), "is not a Sigstore attestation bundle")
			entries, readErr := os.ReadDir(dir)
			require.NoError(t, readErr)
			assert.Empty(t, entries, "nothing is written for something that is not a bundle")
		})
	}
}

func TestStorePut_FailsOnAMissingFile(t *testing.T) {
	op, _ := putOp(map[string]any{flags.StoreDir: t.TempDir()})

	err := op.Execute(t.Context(), []string{filepath.Join(t.TempDir(), "absent.json")})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to open")
}

func TestStorePut_RefusesABundleOverTheSizeLimit(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject())
	path := writeFile(t, t.TempDir(), "big.json", bundle)
	op, _ := putOp(map[string]any{flags.StoreDir: dir, flags.StoreMaxObjectSize: len(bundle) - 1})

	err := op.Execute(t.Context(), []string{path})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "larger than")
	assert.Empty(t, objectsOf(t, dir, "gitCommit", commitSHA))

	fits, _ := putOp(map[string]any{flags.StoreDir: dir, flags.StoreMaxObjectSize: len(bundle)})
	require.NoError(t, fits.Execute(t.Context(), []string{path}), "exactly the limit is allowed")
}

func TestStorePut_ReadsOneBundleFromStandardInput(t *testing.T) {
	dir := t.TempDir()
	bundle := bundleFor(t, gitPred, gitSubject())
	op, _ := putOp(map[string]any{flags.StoreDir: dir})
	op.stdin = bytes.NewReader(bundle)

	require.NoError(t, op.Validate([]string{"-"}))
	require.NoError(t, op.Execute(t.Context(), []string{"-"}))

	assert.Equal(t, "-", op.GetResult().Bundles[0].Source)
	assert.Equal(t, [][]byte{bundle}, objectsOf(t, dir, "gitCommit", commitSHA))

	notABundle, _ := putOp(map[string]any{flags.StoreDir: dir})
	notABundle.stdin = strings.NewReader("junk")
	err := notABundle.Execute(t.Context(), []string{"-"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "standard input is not a Sigstore attestation bundle")
}

func TestStorePut_StopsAtTheFirstFailureAndKeepsWhatWasStored(t *testing.T) {
	dir := t.TempDir()
	src := t.TempDir()
	good := writeFile(t, src, "good.json", bundleFor(t, gitPred, gitSubject()))
	bad := writeFile(t, src, "bad.json", []byte("junk"))
	never := writeFile(t, src, "never.json", bundleFor(t, gitPred, intoto.Subject{Name: "t", Digest: map[string]string{"gitTree": treeSHA}}))
	op, _ := putOp(map[string]any{flags.StoreDir: dir})

	err := op.Execute(t.Context(), []string{good, bad, never})

	require.Error(t, err)
	require.Len(t, op.GetResult().Bundles, 1, "the result holds what was stored before the failure")
	assert.Len(t, objectsOf(t, dir, "gitCommit", commitSHA), 1)
	assert.Empty(t, objectsOf(t, dir, "gitTree", treeSHA), "the bundle after the failure was not attempted")
}

func TestStorePut_WorksWithNoHardLinks(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	op, _ := putOp(map[string]any{flags.StoreDir: dir, flags.StoreNoHardLinks: true})

	require.NoError(t, op.Validate([]string{path}))
	require.NoError(t, op.Execute(t.Context(), []string{path}))

	assert.Len(t, objectsOf(t, dir, "gitCommit", commitSHA), 1)
}

func TestStorePut_StoresUnderThePrefix(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	op, _ := putOp(map[string]any{flags.StoreDir: dir, flags.StorePrefix: "team-1/prod"})

	require.NoError(t, op.Execute(t.Context(), []string{path}))

	assert.Contains(t, op.GetResult().Bundles[0].Objects[0].Location, filepath.Join("team-1", "prod"))
	assert.Empty(t, objectsOf(t, dir, "gitCommit", commitSHA), "not at the root")
}

func TestStorePut_ReportsAStoreThatCannotBeWritten(t *testing.T) {
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	op, _ := putOp(map[string]any{flags.StoreDir: filepath.Join(path, "not-a-dir")})

	err := op.Execute(t.Context(), []string{path})

	require.Error(t, err)
	assert.Empty(t, op.GetResult().Bundles)
}
