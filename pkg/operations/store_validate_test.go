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
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	pkgerrors "github.com/thomsonreuters/stamp/pkg/errors"
)

// locationCases are store flag combinations that must be rejected, whichever
// store command they are given to.
var locationCases = []struct {
	name   string
	values map[string]any
	want   string
}{
	{"no store at all", map[string]any{}, "a store is required"},
	{"both a directory and a bucket", map[string]any{flags.StoreDir: "d", flags.StoreBucket: "b"}, "mutually exclusive"},

	{"a region with a directory", map[string]any{flags.StoreDir: "d", flags.StoreRegion: "us-east-1"}, "--region applies to an S3 store"},
	{
		"an endpoint with a directory",
		map[string]any{flags.StoreDir: "d", flags.StoreEndpoint: "https://s3.example.org"},
		"--endpoint applies to an S3 store",
	},
	{"path-style with a directory", map[string]any{flags.StoreDir: "d", flags.StorePathStyle: true}, "--path-style applies to an S3 store"},
	{"no-hard-links with a bucket", map[string]any{flags.StoreBucket: "b", flags.StoreNoHardLinks: true}, "applies to a directory store"},

	{"a bucket that is a path", map[string]any{flags.StoreBucket: "a/b"}, "not a path or URL"},
	{"a bucket that is a URL", map[string]any{flags.StoreBucket: "s3://b"}, "not a path or URL"},
	{"a bucket with a space", map[string]any{flags.StoreBucket: "a b"}, "not a path or URL"},
	{"an endpoint with no scheme", map[string]any{flags.StoreBucket: "b", flags.StoreEndpoint: "localhost:9000"}, "must start with http"},
	{"an endpoint with another scheme", map[string]any{flags.StoreBucket: "b", flags.StoreEndpoint: "ftp://h"}, "must start with http"},
	{"a plain http endpoint without --insecure", map[string]any{flags.StoreBucket: "b", flags.StoreEndpoint: "http://localhost:9000"}, "--insecure"},

	{"a prefix that escapes the store", map[string]any{flags.StoreDir: "d", flags.StorePrefix: "../other"}, "prefix"},
	{"a prefix with an empty segment", map[string]any{flags.StoreBucket: "b", flags.StorePrefix: "a//b"}, "prefix"},
	{"a negative size limit", map[string]any{flags.StoreDir: "d", flags.StoreMaxObjectSize: -1}, "must not be negative"},
	{"a negative object limit", map[string]any{flags.StoreDir: "d", flags.StoreMaxObjects: -1}, "must not be negative"},
}

// locationControls are the valid neighbours of the cases above.
var locationControls = []map[string]any{
	{flags.StoreDir: "d"},
	{flags.StoreDir: "d", flags.StorePrefix: "team-1/prod", flags.StoreNoHardLinks: true},
	{flags.StoreDir: "d", flags.StoreMaxObjectSize: 1024, flags.StoreMaxObjects: 10},
	{flags.StoreBucket: "my-attestations"},
	{flags.StoreBucket: "b", flags.StoreRegion: "us-east-1", flags.StorePrefix: "p", flags.StorePathStyle: true},
	{flags.StoreBucket: "b", flags.StoreEndpoint: "https://s3.example.org"},
	{flags.StoreBucket: "b", flags.StoreEndpoint: "http://localhost:9000", flags.Insecure: true},
}

func TestStorePut_Validate_ConflictingStoreSettingsAreRejected(t *testing.T) {
	for _, tt := range locationCases {
		t.Run(tt.name, func(t *testing.T) {
			op, _ := putOp(tt.values)

			err := op.Validate([]string{"bundle.json"})

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
	for i, values := range locationControls {
		op, _ := putOp(values)
		assert.NoError(t, op.Validate([]string{"bundle.json"}), "control %d: %v", i, values)
	}
}

func TestStoreGet_Validate_ConflictingStoreSettingsAreRejected(t *testing.T) {
	subject := []string{"gitCommit:" + commitSHA}
	for _, tt := range locationCases {
		t.Run(tt.name, func(t *testing.T) {
			values := map[string]any{flags.StoreGetSubject: subject}
			maps.Copy(values, tt.values)
			op, _ := getOp(values)

			err := op.Validate()

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
	for i, values := range locationControls {
		withSubject := map[string]any{flags.StoreGetSubject: subject}
		maps.Copy(withSubject, values)
		op, _ := getOp(withSubject)
		assert.NoError(t, op.Validate(), "control %d: %v", i, values)
	}
}

func TestStorePut_Validate_ArgumentsAndAlgorithms(t *testing.T) {
	dir := map[string]any{flags.StoreDir: "d"}
	tests := []struct {
		name   string
		values map[string]any
		args   []string
		want   string
	}{
		{"no files", dir, nil, "at least one bundle file"},
		{"an empty path", dir, []string{"a.json", ""}, "a bundle path is empty"},
		{"standard input twice", dir, []string{"-", "-"}, "only once"},
		{
			"an unsupported algorithm",
			map[string]any{flags.StoreDir: "d", flags.StorePutAlgorithm: []string{"sha1"}},
			[]string{"a.json"},
			`unsupported digest name "sha1"`,
		},
		{
			"one good algorithm and one bad",
			map[string]any{flags.StoreDir: "d", flags.StorePutAlgorithm: []string{"gitCommit", "md5"}},
			[]string{"a.json"},
			`"md5"`,
		},
		{
			"an algorithm in the wrong case",
			map[string]any{flags.StoreDir: "d", flags.StorePutAlgorithm: []string{"gitcommit"}},
			[]string{"a.json"},
			"unsupported digest name",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, _ := putOp(tt.values)

			err := op.Validate(tt.args)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}

	for _, args := range [][]string{{"a.json"}, {"a.json", "b.json"}, {"-"}, {"a.json", "-"}} {
		op, _ := putOp(map[string]any{flags.StoreDir: "d", flags.StorePutAlgorithm: []string{"gitCommit", "sha256", "gitTree"}})
		assert.NoError(t, op.Validate(args), "%v", args)
	}
}

func TestStoreGet_Validate_SubjectsAndOutputDir(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a-file")
	require.NoError(t, os.WriteFile(file, nil, 0o644))

	tests := []struct {
		name   string
		values map[string]any
		want   string
	}{
		{"no subject", map[string]any{flags.StoreDir: "d"}, "at least one --subject"},
		{"a subject with no colon", map[string]any{flags.StoreDir: "d", flags.StoreGetSubject: []string{"gitCommit"}}, "is not algorithm:value"},
		{
			"an unsupported algorithm",
			map[string]any{flags.StoreDir: "d", flags.StoreGetSubject: []string{"sha1:" + commitSHA}},
			"unsupported algorithm",
		},
		{
			"a value that is not hex",
			map[string]any{flags.StoreDir: "d", flags.StoreGetSubject: []string{"gitCommit:" + "zz" + commitSHA[2:]}},
			"lowercase hex",
		},
		{"a value that is too short", map[string]any{flags.StoreDir: "d", flags.StoreGetSubject: []string{"gitCommit:abc"}}, "lowercase hex"},
		{
			"a value that tries to leave the store",
			map[string]any{flags.StoreDir: "d", flags.StoreGetSubject: []string{"gitCommit:../../etc/passwd"}},
			"lowercase hex",
		},
		{
			"one good subject and one bad",
			map[string]any{flags.StoreDir: "d", flags.StoreGetSubject: []string{"gitCommit:" + commitSHA, "md5:abc"}},
			"unsupported algorithm",
		},
		{
			"an output directory that is a file",
			map[string]any{flags.StoreDir: "d", flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}, flags.StoreGetOutputDir: file},
			"is not a directory",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			op, _ := getOp(tt.values)

			err := op.Validate()

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}

	for _, values := range []map[string]any{
		{flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}},
		{flags.StoreGetSubject: []string{"sha256:" + imageSHA, "gitTree:" + treeSHA}},
		{flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}, flags.StoreGetOutputDir: filepath.Join(t.TempDir(), "not-yet")},
		{flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}, flags.StoreGetOutputDir: t.TempDir()},
	} {
		values[flags.StoreDir] = "d"
		op, _ := getOp(values)
		assert.NoError(t, op.Validate(), "%v", values)
	}
}

func TestStoreValidate_ReportsEveryProblemAtOnce(t *testing.T) {
	op, _ := getOp(map[string]any{
		flags.StoreDir: "d", flags.StoreBucket: "b", flags.StoreGetSubject: []string{"md5:abc"}, flags.StoreMaxObjects: -1,
	})

	err := op.Validate()

	require.Error(t, err)
	for _, want := range []string{"mutually exclusive", "unsupported algorithm", "must not be negative"} {
		assert.Contains(t, err.Error(), want, "one run shows all the problems, not just the first")
	}
}

// A symbolic link below --dir is refused, and the error says what to do about it.
func TestStoreOperations_RefuseALinkBelowTheStoreDirectory(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "sha256")); err != nil {
		t.Skipf("cannot create symbolic links here: %v", err)
	}
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))

	put, _ := putOp(map[string]any{flags.StoreDir: dir})
	putErr := put.Execute(t.Context(), []string{path})
	get, _ := getOp(map[string]any{flags.StoreDir: dir, flags.StoreGetSubject: []string{"sha256:" + imageSHA}})
	getErr := get.Execute(t.Context())

	require.Error(t, putErr)
	require.Error(t, getErr)
	for name, err := range map[string]error{"put": putErr, "get": getErr} {
		assert.Contains(t, err.Error(), "symbolic link", "%s: the cause is named", name)
		var withSuggestions *pkgerrors.BaseError
		require.ErrorAs(t, err, &withSuggestions, name)
		assert.Contains(t, strings.Join(withSuggestions.Suggestions, " "), "Replace the link with a real directory", "%s: and so is the fix", name)
	}
	entries, err := os.ReadDir(outside)
	require.NoError(t, err)
	assert.Empty(t, entries, "nothing was written through the link")
	assert.Nil(t, get.GetResult(), "a lookup that cannot be answered returns nothing")
}
