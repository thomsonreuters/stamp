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

package flags

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	plugincobra "github.com/thomsonreuters/stamp/plugins/cobra"
	"gopkg.in/yaml.v3"
)

// mappedFlag is one entry of the flag mapping file.
type mappedFlag struct {
	Flag       string   `yaml:"flag"`
	ConfigPath string   `yaml:"config_path"`
	Type       string   `yaml:"type"`
	Default    any      `yaml:"default"`
	Requires   []string `yaml:"requires"`
}

func readYAML(t *testing.T, name string, out any) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", name))
	require.NoError(t, err)
	require.NoError(t, yaml.Unmarshal(data, out))
}

func mappedType(ft plugincobra.FlagType) string {
	switch ft {
	case plugincobra.StringFlag:
		return "string"
	case plugincobra.BoolFlag:
		return "boolean"
	case plugincobra.StringArrayFlag, plugincobra.StringSliceFlag:
		return "string_array"
	case plugincobra.IntFlag:
		return "integer"
	case plugincobra.DurationFlag:
		return "duration"
	default:
		return "unknown"
	}
}

// The mapping files document every run flag. They had drifted: they listed a
// --spec flag that does not exist and left out eight that do. This keeps them
// in step with pkg/config/flags/run.go.
func TestRunFlagsMatchTheMappingFiles(t *testing.T) {
	var mapping struct {
		RunFlags map[string]mappedFlag `yaml:"run_flags"`
	}
	readYAML(t, "flag-path-command-mapping.yaml", &mapping)
	require.NotEmpty(t, mapping.RunFlags)

	for name, def := range RunFlags {
		t.Run(name, func(t *testing.T) {
			entry, ok := mapping.RunFlags[name]
			require.True(t, ok, "run flag --%s is missing from flag-path-command-mapping.yaml", name)

			assert.Equal(t, def.ConfigPath, entry.ConfigPath)
			assert.Equal(t, mappedType(def.Type), entry.Type)
			assert.Equal(t, fmt.Sprint(normalizeDefault(def.Default)), fmt.Sprint(normalizeDefault(entry.Default)), "default")

			wantFlag := "--" + name
			if def.ShortName != "" {
				wantFlag += ", -" + def.ShortName
			}
			assert.Equal(t, wantFlag, entry.Flag)

			var requires []string
			if def.Constraints != nil {
				requires = def.Constraints.Requires
			}
			assert.ElementsMatch(t, requires, entry.Requires, "requires")
		})
	}

	for name := range mapping.RunFlags {
		_, ok := RunFlags[name]
		assert.True(t, ok, "flag-path-command-mapping.yaml lists run flag --%s, which does not exist", name)
	}
}

func normalizeDefault(v any) any {
	switch d := v.(type) {
	case nil:
		return ""
	case []string:
		return strings.Join(d, ",")
	case []any:
		parts := make([]string, len(d))
		for i, item := range d {
			parts[i] = fmt.Sprint(item)
		}
		return strings.Join(parts, ",")
	default:
		return v
	}
}

func TestRunConfigPathsAreListedInBothMappingFiles(t *testing.T) {
	raw := map[string]any{}
	readYAML(t, "flag-path-command-mapping.yaml", &raw)
	listed := collectPaths(raw, "commands.run.")
	var want []string
	for _, def := range RunFlags {
		want = append(want, def.ConfigPath)
	}
	slices.Sort(want)

	assert.Equal(t, want, listed, "the per-command path list in flag-path-command-mapping.yaml")

	var structure struct {
		Commands struct {
			Run map[string]any `yaml:"run"`
		} `yaml:"commands"`
	}
	readYAML(t, "config-structure-mapping.yaml", &structure)
	var keys []string
	for key := range structure.Commands.Run {
		keys = append(keys, "commands.run."+key)
	}
	slices.Sort(keys)
	assert.Equal(t, want, keys, "the commands.run block in config-structure-mapping.yaml")
}

// collectPaths returns, sorted and without duplicates, every string value under
// root that starts with prefix and sits in a list.
func collectPaths(node any, prefix string) []string {
	seen := map[string]bool{}
	var walk func(any)
	walk = func(n any) {
		switch v := n.(type) {
		case map[string]any:
			for _, child := range v {
				walk(child)
			}
		case []any:
			for _, item := range v {
				if s, ok := item.(string); ok && strings.HasPrefix(s, prefix) {
					seen[s] = true
				}
				walk(item)
			}
		}
	}
	walk(node)

	out := make([]string, 0, len(seen))
	for path := range seen {
		out = append(out, path)
	}
	slices.Sort(out)
	return out
}
