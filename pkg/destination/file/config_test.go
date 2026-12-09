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

package file

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestValidateConfig_AcceptsEverySetting(t *testing.T) {
	err := New().ValidateConfig(map[string]any{
		"path":          "./out/${attestor}/${id}.json",
		"permissions":   "0600",
		"create_dirs":   true,
		"overwrite":     false,
		"compression":   "gzip",
		"pretty":        true,
		"atomic_writes": true,
		"format":        "json",
		"aggregate":     false,
		"metadata":      map[string]any{"team": "prodsec"},
	})

	require.NoError(t, err)
	assert.NoError(t, New().ValidateConfig(nil), "no settings means the defaults")
	assert.NoError(t, New().ValidateConfig(map[string]any{}))
}

func TestValidateConfig_RejectsUnknownSettings(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]any
		want   string
	}{
		{"a misspelled path would write to the default one", map[string]any{"pth": "./out"}, "unknown setting pth"},
		{"several, sorted", map[string]any{"zeta": 1, "alpha": 2, "path": "./x"}, "unknown setting alpha, zeta"},
		{"a setting that belongs to s3", map[string]any{"path": "./x", "bucket": "b"}, "unknown setting bucket"},
		{"a legacy template key", map[string]any{"template": "${id}.json"}, "unknown setting template"},
		{"a legacy collection template", map[string]any{"collection_template": "${id}.json"}, "unknown setting collection_template"},
		{"the right word, the wrong case", map[string]any{"Path": "./x"}, "unknown setting Path"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := New().ValidateConfig(tt.config)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
			assert.Contains(t, err.Error(), "valid: path, permissions", "the message says what is accepted")
		})
	}
}

func TestValidateConfig_RejectsWrongTypes(t *testing.T) {
	tests := []struct {
		name   string
		config map[string]any
		want   string
	}{
		{"path is a number", map[string]any{"path": 5}, "path must be string"},
		{"path is a list", map[string]any{"path": []string{"./a"}}, "path must be string"},
		{"permissions is a number", map[string]any{"permissions": 644}, "permissions must be string"},
		{"compression is a bool", map[string]any{"compression": true}, "compression must be string"},
		{"format is a number", map[string]any{"format": 1}, "format must be string"},
		{"create_dirs is a string", map[string]any{"create_dirs": "no"}, "create_dirs must be bool"},
		{"overwrite is a number", map[string]any{"overwrite": 1}, "overwrite must be bool"},
		{"pretty is a string", map[string]any{"pretty": "yes"}, "pretty must be bool"},
		{"atomic_writes is a string", map[string]any{"atomic_writes": "false"}, "atomic_writes must be bool"},
		{"aggregate is a string", map[string]any{"aggregate": "true"}, "aggregate must be bool"},
		{"metadata is a string", map[string]any{"metadata": "team=x"}, "metadata must be a map"},
		{"metadata is a list", map[string]any{"metadata": []any{"x"}}, "metadata must be a map"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := New().ValidateConfig(tt.config)

			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

// The settings the file destination already enforced still are.
func TestValidateConfig_ExistingRulesStillApply(t *testing.T) {
	for name, config := range map[string]map[string]any{
		"unknown compression":                   {"compression": "rot13"},
		"unknown format":                        {"format": "xml"},
		"permissions that are not octal":        {"permissions": "9999"},
		"aggregate with a per-attestation path": {"aggregate": true, "path": "./out/${id}.json"},
	} {
		require.Error(t, New().ValidateConfig(config), name)
	}
}

func TestConfigure_RejectsAndKeepsThePreviousConfiguration(t *testing.T) {
	d := New()
	require.NoError(t, d.Configure(map[string]any{"path": "./kept/${id}.json"}))

	require.Error(t, d.Configure(map[string]any{"path": "./new/${id}.json", "pth": "typo"}))
	require.Error(t, d.Configure(map[string]any{"overwrite": "yes"}))

	assert.Equal(t, "./kept/${id}.json", d.config.Path, "a rejected configuration must not replace the working one")
}

func TestConfigure_AppliesTheSettings(t *testing.T) {
	d := New()

	require.NoError(t, d.Configure(map[string]any{
		"path": "./o/${id}.json", "overwrite": true, "compression": "gzip", "metadata": map[string]any{"k": "v"},
	}))

	assert.Equal(t, "./o/${id}.json", d.config.Path)
	assert.True(t, d.config.Overwrite)
	assert.Equal(t, "gzip", d.config.Compression)
	assert.Equal(t, map[string]string{"k": "v"}, d.config.Metadata)
	assert.True(t, d.config.CreateDirs, "settings left out keep their defaults")
}
