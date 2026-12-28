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
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/logger"
	plugincobra "github.com/thomsonreuters/stamp/plugins/cobra"
)

// recordingConfig remembers every setting that is read through it.
type recordingConfig struct {
	config.ConfigurationIface
	mu   sync.Mutex
	read map[string]bool
}

func record(base config.ConfigurationIface) *recordingConfig {
	return &recordingConfig{ConfigurationIface: base, read: map[string]bool{}}
}

func (r *recordingConfig) note(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.read[key] = true
}

func (r *recordingConfig) GetString(key string) string {
	r.note(key)
	return r.ConfigurationIface.GetString(key)
}

func (r *recordingConfig) GetInt(key string) int {
	r.note(key)
	return r.ConfigurationIface.GetInt(key)
}

func (r *recordingConfig) GetBool(key string) bool {
	r.note(key)
	return r.ConfigurationIface.GetBool(key)
}

func (r *recordingConfig) GetDuration(key string) time.Duration {
	r.note(key)
	return r.ConfigurationIface.GetDuration(key)
}

func (r *recordingConfig) GetStringSlice(key string) []string {
	r.note(key)
	return r.ConfigurationIface.GetStringSlice(key)
}

func (r *recordingConfig) IsSet(key string) bool {
	r.note(key)
	return r.ConfigurationIface.IsSet(key)
}

func (r *recordingConfig) keys() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys := make([]string, 0, len(r.read))
	for key := range r.read {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// settable returns the config paths a user can set on the command line for a
// store command: its own flags and the ones every command inherits from the root.
func settable(groups ...plugincobra.FlagGroup) map[string]bool {
	paths := map[string]bool{}
	for _, group := range append(groups, flags.GlobalFlags, flags.SecurityFlags) {
		for _, def := range group {
			paths[def.ConfigPath] = true
		}
	}
	return paths
}

// An operation that reads a setting no flag can set silently ignores what the
// user wants: that is how the S3 timeout was once unreachable from the command
// line while every unit test, which sets config directly, passed.
func TestStoreOperationsOnlyReadSettingsTheCommandsCanSet(t *testing.T) {
	_, endpoint := newFakeS3(t)
	bundlePath := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))

	t.Run("put", func(t *testing.T) {
		for name, values := range map[string]map[string]any{
			"directory": {flags.StoreDir: t.TempDir()},
			"s3":        s3Flags(endpoint, map[string]any{flags.StorePrefix: "p", flags.StorePutAlgorithm: []string{"gitCommit"}}),
		} {
			cfg := record(settings(values))
			_, out := shown()
			op := NewStorePutOp(cfg, logger.NewNoop(), out)

			require.NoError(t, op.Validate([]string{bundlePath}), name)
			require.NoError(t, op.Execute(t.Context(), []string{bundlePath}), name)

			canSet := settable(flags.StoreLocationFlags, flags.StoreTimeoutFlags, flags.StorePutFlags)
			for _, key := range cfg.keys() {
				assert.True(t, canSet[key], "%s: the put operation reads %q, which no flag of `stamp store put` can set", name, key)
			}
			if name == "s3" {
				assert.Contains(t, cfg.keys(), flags.Timeout, "an S3 store reads the timeout, so this test covers it")
			}
		}
	})

	t.Run("get", func(t *testing.T) {
		for name, values := range map[string]map[string]any{
			"directory": {flags.StoreDir: t.TempDir(), flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}, flags.StoreGetOutputDir: t.TempDir()},
			"s3":        s3Flags(endpoint, map[string]any{flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}}),
		} {
			cfg := record(settings(values))
			_, out := shown()
			op := NewStoreGetOp(cfg, logger.NewNoop(), out)

			require.NoError(t, op.Validate(), name)
			require.NoError(t, op.Execute(t.Context()), name)

			canSet := settable(flags.StoreLocationFlags, flags.StoreTimeoutFlags, flags.StoreGetFlags)
			for _, key := range cfg.keys() {
				assert.True(t, canSet[key], "%s: the get operation reads %q, which no flag of `stamp store get` can set", name, key)
			}
		}
	})
}
