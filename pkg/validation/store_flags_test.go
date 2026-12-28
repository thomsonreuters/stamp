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

package validation

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	plugincobra "github.com/thomsonreuters/stamp/plugins/cobra"
)

// storeGroups are the flag groups of each store command.
func storeGroups(command string) []plugincobra.FlagGroup {
	if command == "get" {
		return []plugincobra.FlagGroup{flags.StoreLocationFlags, flags.StoreTimeoutFlags, flags.StoreGetFlags}
	}
	return []plugincobra.FlagGroup{flags.StoreLocationFlags, flags.StoreTimeoutFlags, flags.StorePutFlags}
}

func storeConstraints(t *testing.T, command string, extra map[string]any, args ...string) error {
	t.Helper()
	return constraintsFor(t, storeGroups(command), extra, args...)
}

func TestStoreFlags_ConflictingCombinationsAreRejected(t *testing.T) {
	tests := []struct {
		name  string
		extra map[string]any
		args  []string
		want  []string // every one must appear in the error
	}{
		{"a directory and a bucket", nil, []string{"--dir", "d", "--bucket", "b"}, []string{"dir", "bucket", "mutually exclusive"}},

		{"a region without a bucket", nil, []string{"--dir", "d", "--region", "us-east-1"}, []string{"region requires bucket to be set"}},
		{"a region with nothing else", nil, []string{"--region", "us-east-1"}, []string{"region requires bucket to be set"}},
		{
			"an endpoint without a bucket",
			nil,
			[]string{"--dir", "d", "--endpoint", "https://s3.example.org"},
			[]string{"endpoint requires bucket to be set"},
		},
		{"path-style without a bucket", nil, []string{"--dir", "d", "--path-style"}, []string{"path-style requires bucket to be set"}},
		{"no-hard-links without a directory", nil, []string{"--bucket", "b", "--no-hard-links"}, []string{"no-hard-links requires dir to be set"}},
		{"no-hard-links with nothing else", nil, []string{"--no-hard-links"}, []string{"no-hard-links requires dir to be set"}},

		{"a plain http endpoint without --insecure", nil, []string{"--bucket", "b", "--endpoint", "http://localhost:9000"},
			[]string{"requires --insecure"}},

		{"a negative size limit", nil, []string{"--dir", "d", "--max-object-size", "-1"}, []string{"max-object-size", "below minimum"}},
		{"a negative object limit", nil, []string{"--dir", "d", "--max-objects", "-5"}, []string{"max-objects", "below minimum"}},
	}
	for _, command := range []string{"put", "get"} {
		for _, tt := range tests {
			t.Run(command+"/"+tt.name, func(t *testing.T) {
				args := tt.args
				if command == "get" {
					args = append([]string{"--subject", "gitCommit:abc"}, args...)
				}

				err := storeConstraints(t, command, tt.extra, args...)

				require.Error(t, err)
				for _, want := range tt.want {
					assert.Contains(t, err.Error(), want)
				}
			})
		}
	}
}

func TestStoreFlags_ValidCombinationsAreAccepted(t *testing.T) {
	tests := map[string]struct {
		extra map[string]any
		args  []string
	}{
		"a directory": {nil, []string{"--dir", "d"}},
		"a directory with a prefix and limits": {
			nil,
			[]string{"--dir", "d", "--prefix", "team-1/prod", "--max-object-size", "1024", "--max-objects", "10"},
		},
		"a directory on a filesystem without hard links": {nil, []string{"--dir", "d", "--no-hard-links"}},
		"a bucket": {nil, []string{"--bucket", "b"}},
		"a bucket with everything S3 has": {
			nil,
			[]string{"--bucket", "b", "--region", "us-east-1", "--prefix", "p", "--endpoint", "https://s3.example.org", "--path-style"},
		},
		"an http endpoint with --insecure": {
			map[string]any{flags.Insecure: true},
			[]string{"--bucket", "b", "--endpoint", "http://localhost:9000", "--path-style"},
		},
		"no store given (the operation says so)": {nil, []string{}},
	}
	for name, tt := range tests {
		for _, command := range []string{"put", "get"} {
			t.Run(command+"/"+name, func(t *testing.T) {
				args := tt.args
				if command == "get" {
					args = append([]string{"--subject", "gitCommit:abc"}, args...)
				}

				assert.NoError(t, storeConstraints(t, command, tt.extra, args...))
			})
		}
	}
}

func TestStoreGetFlags_SubjectIsRequired(t *testing.T) {
	err := storeConstraints(t, "get", nil, "--dir", "d")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "subject")
	assert.Contains(t, err.Error(), "is required")

	assert.NoError(t, storeConstraints(t, "get", nil, "--dir", "d", "--subject", "gitCommit:abc"))
	assert.NoError(t, storeConstraints(t, "get", nil, "--dir", "d", "-s", "gitCommit:abc", "-s", "sha256:def", "-o", "out"))
}

// put has no --subject, and needs none: the statement says what the bundle is about.
func TestStorePutFlags_DoNotRequireASubject(t *testing.T) {
	assert.NoError(t, storeConstraints(t, "put", nil, "--dir", "d", "--algorithm", "gitCommit,gitTree"))
}

// A store configuration saved in the config file reaches every command, since
// the file is shared. Constraints of the store flags, such as TLS for the
// endpoint, must not apply to a command that has no store flags: --timeout is
// registered by both `stamp run` and the store commands under the same config
// path, and that alone must not make the store's constraints apply to a run.
func TestStoreConfiguration_DoesNotConstrainAnUnrelatedRun(t *testing.T) {
	saved := map[string]any{
		flags.StoreBucket:   "evidence",
		flags.StoreEndpoint: "http://localhost:9000", // plain http, and no --insecure
		flags.StoreRegion:   "us-east-1",
	}
	groups := []plugincobra.FlagGroup{flags.RunFlags, flags.ExecutionFlags}

	require.NoError(t, constraintsFor(t, groups, saved, "--attestor", "git", "--timeout", "10s"))
	require.NoError(t, constraintsFor(t, groups, saved, "--attestor", "git"))

	// The same saved configuration still binds the store commands.
	err := constraintsFor(t, storeGroups("put"), saved)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "requires --insecure")
}

// The reverse also holds: a store command registers --timeout, which `stamp
// run` registers through the execution group, and must not be held to the
// execution group's constraints.
func TestStoreCommand_IsNotConstrainedByTheExecutionGroup(t *testing.T) {
	saved := map[string]any{flags.PipelineFailurePolicy: "no-such-policy", flags.MaxRetries: -3}

	require.NoError(t, storeConstraints(t, "put", saved, "--dir", "d", "--timeout", "5s"))

	err := constraintsFor(t, []plugincobra.FlagGroup{flags.RunFlags, flags.ExecutionFlags}, saved, "--attestor", "git")
	require.Error(t, err, "the same saved values do constrain a run")
}
