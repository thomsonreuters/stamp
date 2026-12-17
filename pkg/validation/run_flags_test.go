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

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	plugincobra "github.com/thomsonreuters/stamp/plugins/cobra"
)

// constraintsFor parses args against the given flag groups, binds them to viper
// the way the CLI does, and returns what ValidateCommandConstraints says. extra
// sets values the groups do not own, such as the global --insecure.
func constraintsFor(t *testing.T, groups []plugincobra.FlagGroup, extra map[string]any, args ...string) error {
	t.Helper()

	cmd := &cobra.Command{Use: "test"}
	require.NoError(t, plugincobra.ApplyFlagGroups(cmd, groups))
	require.NoError(t, cmd.ParseFlags(args))

	v := viper.New()
	cmd.Flags().VisitAll(func(f *pflag.Flag) {
		paths := f.Annotations[plugincobra.AnnotationConfigPath]
		if len(paths) == 0 || paths[0] == plugincobra.NoConfig {
			return
		}
		require.NoError(t, v.BindPFlag(paths[0], f))
	})
	for key, value := range extra {
		v.Set(key, value)
	}

	return ValidateCommandConstraints(cmd, config.NewConfiguration(v))
}

// runConstraints checks args against the real run flags.
func runConstraints(t *testing.T, args ...string) error {
	t.Helper()
	return constraintsFor(t, []plugincobra.FlagGroup{flags.RunFlags}, nil, args...)
}

func TestRunFlags_ConflictingCombinationsAreRejected(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want []string // every one must appear in the error
	}{
		// The destination flags depend on each other, and on --persist.
		{"destination without persist", []string{"--attestor", "git", "--destination", "s3"},
			[]string{"destination requires persist to be set"}},
		{"destination-set without destination", []string{"--attestor", "git", "--persist", "--destination-set", "bucket=b"},
			[]string{"destination-set requires destination to be set"}},
		{"destination-set alone", []string{"--attestor", "git", "--destination-set", "bucket=b"},
			[]string{"destination-set requires destination to be set"}},
		{"destination-set without persist", []string{"--attestor", "git", "--destination", "s3", "--destination-set", "bucket=b"},
			[]string{"destination requires persist to be set"}},

		// Persisting is for a single attestor.
		{"persist without attestor", []string{"--persist"},
			[]string{"persist requires attestor to be set"}},
		{"destination and persist without attestor", []string{"--persist", "--destination", "s3"},
			[]string{"persist requires attestor to be set"}},

		// File-only flags still need --persist.
		{"template without persist", []string{"--attestor", "git", "--template", "./x"},
			[]string{"template requires persist to be set"}},
		{"force without persist", []string{"--attestor", "git", "--force"},
			[]string{"force requires persist to be set"}},

		// A single attestor excludes workflow selection.
		{"attestor with all", []string{"--attestor", "git", "--all"},
			[]string{"attestor", "all", "mutually exclusive"}},
		{"attestor with tags", []string{"--attestor", "git", "--tags", "ci"},
			[]string{"attestor", "tags", "mutually exclusive"}},
		{"attestor with include", []string{"--attestor", "git", "--include", "*-prod"},
			[]string{"attestor", "include", "mutually exclusive"}},
		{"attestor with exclude", []string{"--attestor", "git", "--exclude", "x-*"},
			[]string{"attestor", "exclude", "mutually exclusive"}},
		{"set with all", []string{"--attestor", "git", "--set", "k=v", "--all"},
			[]string{"set", "all", "mutually exclusive"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := runConstraints(t, tt.args...)

			require.Error(t, err)
			for _, want := range tt.want {
				assert.Contains(t, err.Error(), want)
			}
		})
	}
}

// The valid combinations next to the invalid ones: without these, a validator
// that rejected everything would pass the test above.
func TestRunFlags_ValidCombinationsAreAccepted(t *testing.T) {
	tests := map[string][]string{
		"nothing":                    {},
		"attestor":                   {"--attestor", "git"},
		"workflows":                  {"--all", "--tags", "ci"},
		"persist":                    {"--attestor", "git", "--persist"},
		"persist to file explicitly": {"--attestor", "git", "--persist", "--destination", "file"},
		"persist with file flags":    {"--attestor", "git", "--persist", "--force", "--template", "./x/${id}.json"},
		"persist to s3":              {"--attestor", "git", "--persist", "--destination", "s3"},
		"persist to s3 with settings": {
			"--attestor",
			"git",
			"--persist",
			"--destination",
			"s3",
			"--destination-set",
			"bucket=b",
			"--destination-set",
			"region=us-east-1",
		},
		"attestor settings next to those": {"--attestor", "git", "--set", "branch=main", "--persist", "--destination", "s3"},
	}
	for name, args := range tests {
		t.Run(name, func(t *testing.T) {
			assert.NoError(t, runConstraints(t, args...))
		})
	}
}

// --persist=false counts as "set" to the Requires constraint, so these pass
// here. The pipeline refuses them, because nothing would be written; see
// TestGetDestinationManager_DestinationSettingsNeedPersist in pkg/pipeline.
// If the constraint ever learns to look at the value, this test should flip.
func TestRunFlags_PersistFalseSatisfiesRequires(t *testing.T) {
	for _, extra := range [][]string{
		{"--destination", "s3"},
		{"--template", "./out/${id}.json"},
		{"--force"},
	} {
		args := append([]string{"--attestor", "git", "--persist=false"}, extra...)
		assert.NoError(t, runConstraints(t, args...), "%v", extra)
	}
}
