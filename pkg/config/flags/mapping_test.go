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
	Flag              string   `yaml:"flag"`
	ConfigPath        string   `yaml:"config_path"`
	Type              string   `yaml:"type"`
	Default           any      `yaml:"default"`
	Required          bool     `yaml:"required"`
	Requires          []string `yaml:"requires"`
	MutuallyExclusive []string `yaml:"mutually_exclusive"`
}

// mappedGroups are the flag groups the mapping files document, by the name of
// their section in flag-path-command-mapping.yaml.
var mappedGroups = map[string]plugincobra.FlagGroup{
	"run_flags":            RunFlags,
	"store_location_flags": StoreLocationFlags,
	"store_timeout_flags":  StoreTimeoutFlags,
	"store_put_flags":      StorePutFlags,
	"store_get_flags":      StoreGetFlags,
}

// mappedCommands are the config path prefixes whose flags the files list per
// command, with the groups that supply them.
var mappedCommands = map[string][]string{
	"commands.run.":   {"run_flags"},
	"commands.store.": {"store_location_flags", "store_timeout_flags", "store_put_flags", "store_get_flags"},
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
	case plugincobra.StringArrayFlag:
		return "string_array"
	case plugincobra.StringSliceFlag:
		return "string_slice"
	case plugincobra.IntFlag:
		return "integer"
	case plugincobra.DurationFlag:
		return "duration"
	default:
		return "unknown"
	}
}

// The mapping files document every flag of these commands. They had drifted:
// they listed a --spec flag that does not exist and left out eight that do.
// This keeps them in step with the flag definitions.
func TestFlagsMatchTheMappingFiles(t *testing.T) {
	var doc map[string]yaml.Node
	readYAML(t, "flag-path-command-mapping.yaml", &doc)

	for section, group := range mappedGroups {
		t.Run(section, func(t *testing.T) {
			node, ok := doc[section]
			require.True(t, ok, "flag-path-command-mapping.yaml has no %s section", section)
			var mapped map[string]mappedFlag
			require.NoError(t, node.Decode(&mapped))
			require.NotEmpty(t, mapped)

			for name, def := range group {
				t.Run(name, func(t *testing.T) {
					entry, ok := mapped[name]
					require.True(t, ok, "flag --%s is missing from %s", name, section)

					assert.Equal(t, def.ConfigPath, entry.ConfigPath)
					assert.Equal(t, mappedType(def.Type), entry.Type)
					assert.Equal(t, fmt.Sprint(normalizeDefault(def.Default)), fmt.Sprint(normalizeDefault(entry.Default)), "default")

					wantFlag := "--" + name
					if def.ShortName != "" {
						wantFlag += ", -" + def.ShortName
					}
					assert.Equal(t, wantFlag, entry.Flag)

					var requires, exclusive []string
					required := false
					if def.Constraints != nil {
						requires = def.Constraints.Requires
						exclusive = def.Constraints.MutuallyExclusive
						required = def.Constraints.Required
					}
					assert.ElementsMatch(t, requires, entry.Requires, "requires")
					assert.ElementsMatch(t, exclusive, entry.MutuallyExclusive, "mutually_exclusive")
					assert.Equal(t, required, entry.Required, "required")
				})
			}

			for name := range mapped {
				_, ok := group[name]
				assert.True(t, ok, "%s lists flag --%s, which does not exist", section, name)
			}
		})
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

// expectedPaths returns, sorted, the config paths of the groups under prefix.
func expectedPaths(prefix string, sections []string) []string {
	var paths []string
	for _, section := range sections {
		for _, def := range mappedGroups[section] {
			if strings.HasPrefix(def.ConfigPath, prefix) {
				paths = append(paths, def.ConfigPath)
			}
		}
	}
	slices.Sort(paths)
	return paths
}

func TestConfigPathsAreListedInBothMappingFiles(t *testing.T) {
	var index map[string]any
	readYAML(t, "flag-path-command-mapping.yaml", &index)

	var structure struct {
		Commands map[string]any `yaml:"commands"`
	}
	readYAML(t, "config-structure-mapping.yaml", &structure)

	for prefix, sections := range mappedCommands {
		t.Run(prefix, func(t *testing.T) {
			want := expectedPaths(prefix, sections)
			require.NotEmpty(t, want)

			assert.Equal(t, want, collectPaths(index, prefix), "the per-command path list in flag-path-command-mapping.yaml")

			command := strings.TrimSuffix(strings.TrimPrefix(prefix, "commands."), ".")
			block, ok := structure.Commands[command].(map[string]any)
			require.True(t, ok, "config-structure-mapping.yaml has no commands.%s block", command)
			assert.Equal(t, want, leafPaths(block, "commands."+command), "the commands.%s block in config-structure-mapping.yaml", command)
		})
	}
}

// collectPaths returns, sorted and without duplicates, every string in a list
// under root that starts with prefix.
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

// leafPaths flattens a nested block into dotted config paths, sorted. A value
// that is a list or a scalar is a leaf: it is a setting, not a section.
func leafPaths(block map[string]any, prefix string) []string {
	var paths []string
	for key, value := range block {
		path := prefix + "." + key
		if nested, ok := value.(map[string]any); ok {
			paths = append(paths, leafPaths(nested, path)...)
			continue
		}
		paths = append(paths, path)
	}
	slices.Sort(paths)
	return paths
}
