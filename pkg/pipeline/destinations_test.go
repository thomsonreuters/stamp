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

package pipeline

import (
	"context"
	"maps"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/destination"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/output"
)

// configFrom builds a real configuration from YAML.
func configFrom(t *testing.T, yaml string) config.ConfigurationIface {
	t.Helper()
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(yaml)))
	return config.NewConfiguration(v)
}

// configWith builds a configuration from flag values.
func configWith(values map[string]any) config.ConfigurationIface {
	v := viper.New()
	for key, value := range values {
		v.Set(key, value)
	}
	return config.NewConfiguration(v)
}

func basePipeline(cfg config.ConfigurationIface) *BasePipeline {
	return NewBasePipeline(cfg, logger.NewNoop(), output.NewNoop())
}

func TestPersistSpec(t *testing.T) {
	tests := []struct {
		name     string
		values   map[string]any
		wantType string
		wantName string
		wantErr  string
		check    func(t *testing.T, cfg map[string]any)
	}{
		{
			name: "file by default", values: map[string]any{flags.RunPersist: true},
			wantType: "file", wantName: "persist-file",
			check: func(t *testing.T, cfg map[string]any) {
				assert.Equal(t, "./attestations/${attestor}/${id}.sigstore.json", cfg["path"])
				assert.Equal(t, false, cfg["overwrite"])
			},
		},
		{
			name:     "file with template and force",
			values:   map[string]any{flags.RunPersist: true, flags.RunTemplate: "./out/${id}.json", flags.RunForce: true},
			wantType: "file", wantName: "persist-file",
			check: func(t *testing.T, cfg map[string]any) {
				assert.Equal(t, "./out/${id}.json", cfg["path"])
				assert.Equal(t, true, cfg["overwrite"])
			},
		},
		{
			name: "explicit file", values: map[string]any{flags.RunPersist: true, flags.RunDestination: "file"},
			wantType: "file", wantName: "persist-file",
		},
		{
			name: "s3 with settings",
			values: map[string]any{
				flags.RunPersist: true, flags.RunDestination: "s3",
				flags.RunDestinationSet: []string{"bucket=my-bucket", "region = us-east-1", "prefix=team/prod"},
			},
			wantType: "s3", wantName: "persist-s3",
			check: func(t *testing.T, cfg map[string]any) {
				assert.Equal(t, map[string]any{"bucket": "my-bucket", "region": "us-east-1", "prefix": "team/prod"}, cfg)
			},
		},
		{
			name: "value may contain equals", values: map[string]any{
				flags.RunPersist: true, flags.RunDestination: "s3", flags.RunDestinationSet: []string{"endpoint=http://h/?a=b"},
			},
			wantType: "s3", wantName: "persist-s3",
			check: func(t *testing.T, cfg map[string]any) { assert.Equal(t, "http://h/?a=b", cfg["endpoint"]) },
		},
		{
			name: "numeric bucket stays a string", values: map[string]any{
				flags.RunPersist: true, flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket=123456"},
			},
			wantType: "s3", wantName: "persist-s3",
			check: func(t *testing.T, cfg map[string]any) { assert.Equal(t, "123456", cfg["bucket"]) },
		},
		{
			name: "template with s3", wantErr: "apply only to the file destination",
			values: map[string]any{flags.RunPersist: true, flags.RunDestination: "s3", flags.RunTemplate: "./x"},
		},
		{
			name: "force with s3", wantErr: "apply only to the file destination",
			values: map[string]any{flags.RunPersist: true, flags.RunDestination: "s3", flags.RunForce: true},
		},
		{
			name: "settings with file", wantErr: "does not apply to the file destination",
			values: map[string]any{flags.RunPersist: true, flags.RunDestinationSet: []string{"bucket=b"}},
		},
		{
			name: "malformed setting", wantErr: "expected key=value",
			values: map[string]any{flags.RunPersist: true, flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket"}},
		},
		{
			name: "empty key", wantErr: "expected key=value",
			values: map[string]any{flags.RunPersist: true, flags.RunDestination: "s3", flags.RunDestinationSet: []string{"=b"}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := basePipeline(configWith(tt.values)).persistSpec()
			if tt.wantErr != "" {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantType, spec.typ)
			assert.Equal(t, tt.wantName, spec.name)
			if tt.check != nil {
				tt.check(t, spec.config)
			}
		})
	}
}

func TestGetDestinationManager(t *testing.T) {
	t.Run("persist off", func(t *testing.T) {
		m, err := basePipeline(configWith(nil)).GetDestinationManager()
		require.NoError(t, err)
		assert.Nil(t, m)
	})

	t.Run("file keeps its name and is cached", func(t *testing.T) {
		p := basePipeline(configWith(map[string]any{flags.RunPersist: true}))
		m, err := p.GetDestinationManager()
		require.NoError(t, err)
		assert.Equal(t, []string{"persist-file"}, m.ListDestinations())
		again, err := p.GetDestinationManager()
		require.NoError(t, err)
		assert.Same(t, m, again)
	})

	t.Run("s3 needs no AWS access to build", func(t *testing.T) {
		p := basePipeline(configWith(map[string]any{
			flags.RunPersist: true, flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket=my-bucket"},
		}))
		m, err := p.GetDestinationManager()
		require.NoError(t, err)
		assert.Equal(t, []string{"persist-s3"}, m.ListDestinations())
		assert.Equal(t, "s3", m.GetDestination("persist-s3").Type())
	})

	t.Run("unknown type lists what exists", func(t *testing.T) {
		p := basePipeline(configWith(map[string]any{flags.RunPersist: true, flags.RunDestination: "ftp"}))
		_, err := p.GetDestinationManager()
		require.ErrorIs(t, err, destination.ErrDestinationNotFound)
		assert.Contains(t, err.Error(), "available: file, s3")
	})

	t.Run("s3 without a bucket", func(t *testing.T) {
		p := basePipeline(configWith(map[string]any{
			flags.RunPersist: true, flags.RunDestination: "s3", flags.RunDestinationSet: []string{"region=us-east-1"},
		}))
		_, err := p.GetDestinationManager()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bucket is required")
	})

	t.Run("credentials are refused with an explanation", func(t *testing.T) {
		p := basePipeline(configWith(map[string]any{
			flags.RunPersist: true, flags.RunDestination: "s3",
			flags.RunDestinationSet: []string{"bucket=b", "access_key=AKIA-SECRET-VALUE-1", "secret_key=SECRET-VALUE-2"},
		}))
		_, err := p.GetDestinationManager()
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown setting access_key, secret_key")
		assert.Contains(t, err.Error(), "default AWS credential chain")
		assert.NotContains(t, err.Error(), "SECRET-VALUE", "a secret value must never be echoed")
	})
}

func TestUseDestinations(t *testing.T) {
	s3cfg := map[string]any{"bucket": "b"}

	t.Run("none leaves persist alone", func(t *testing.T) {
		p := basePipeline(configWith(nil))
		require.NoError(t, p.UseDestinations(nil))
		assert.Nil(t, p.destManager)
	})

	t.Run("names default to the type and are made unique", func(t *testing.T) {
		p := basePipeline(configWith(nil))
		require.NoError(t, p.UseDestinations([]config.Destination{
			{Type: "s3", Config: s3cfg},
			{Type: "s3", Config: map[string]any{"bucket": "other"}},
			{Type: "file", Config: map[string]any{"path": "./a/${id}.json"}},
			{Name: "audit", Type: "s3", Config: s3cfg},
		}))
		assert.Equal(t, []string{"audit", "file", "s3", "s3-2"}, sorted(p.destManager.ListDestinations()))
	})

	t.Run("replaces the destination --persist selects", func(t *testing.T) {
		p := basePipeline(configWith(map[string]any{flags.RunPersist: true}))
		require.NoError(t, p.UseDestinations([]config.Destination{{Type: "s3", Config: s3cfg}}))

		m, err := p.GetDestinationManager()

		require.NoError(t, err)
		assert.Equal(t, []string{"s3"}, m.ListDestinations(), "the workflow's destinations win over --persist")
	})

	t.Run("workflow destinations need no --persist", func(t *testing.T) {
		p := basePipeline(configWith(nil))
		require.NoError(t, p.UseDestinations([]config.Destination{{Type: "s3", Config: s3cfg}}))

		m, err := p.GetDestinationManager()

		require.NoError(t, err)
		require.NotNil(t, m)
	})

	t.Run("bad type, bad config", func(t *testing.T) {
		err := basePipeline(configWith(nil)).UseDestinations([]config.Destination{{Type: "nope"}})
		require.ErrorIs(t, err, destination.ErrDestinationNotFound)

		err = basePipeline(configWith(nil)).UseDestinations([]config.Destination{{Type: "s3", Config: map[string]any{}}})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "bucket is required")
	})

	t.Run("the caller's config map is not modified", func(t *testing.T) {
		cfg := map[string]any{"bucket": "b"}
		require.NoError(t, basePipeline(configWith(nil)).UseDestinations([]config.Destination{{Type: "s3", Config: cfg}}))
		assert.Equal(t, map[string]any{"bucket": "b"}, cfg)
	})
}

func sorted(in []string) []string {
	out := append([]string(nil), in...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

const workflowYAML = `
workflows:
  - name: source
    output_mode: individual
    destinations:
      - type: s3
        config:
          bucket: tr-attestations
          region: us-east-1
          prefix: source
          path_style: false
          max_object_size: 1048576
          timeout: 20s
      - name: local-copy
        type: file
        config:
          path: ./attestations/${attestor}/${id}.sigstore.json
    attestors:
      - name: git
        type: git
  - name: plain
    attestors:
      - name: git
        type: git
`

func TestWorkflowDestinations_DecodeFromYAML(t *testing.T) {
	p := NewWorkflowPipeline("source", configFrom(t, workflowYAML), logger.NewNoop(), output.NewNoop())

	wf, err := p.loadWorkflow()

	require.NoError(t, err)
	require.Len(t, wf.Destinations, 2)
	assert.Equal(t, "s3", wf.Destinations[0].Type)
	assert.Equal(t, "tr-attestations", wf.Destinations[0].Config["bucket"])
	assert.Equal(t, "local-copy", wf.Destinations[1].Name)

	require.NoError(t, p.UseDestinations(wf.Destinations), "the decoded settings are valid for the real destinations")
	assert.Equal(t, []string{"local-copy", "s3"}, sorted(p.destManager.ListDestinations()))

	plain := NewWorkflowPipeline("plain", configFrom(t, workflowYAML), logger.NewNoop(), output.NewNoop())
	wf, err = plain.loadWorkflow()
	require.NoError(t, err)
	assert.Empty(t, wf.Destinations, "a workflow without destinations is unchanged")
}

func TestPrepareDestinations(t *testing.T) {
	overlay := func(mode string) config.ConfigurationIface { return configWith(map[string]any{flags.OutputMode: mode}) }
	s3 := config.Destination{Type: "s3", Config: map[string]any{"bucket": "b"}}
	file := config.Destination{Type: "file", Config: map[string]any{"path": "./a/${id}.json"}}

	t.Run("nothing configured", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())
		require.NoError(t, p.prepareDestinations(&config.Workflow{}, overlay("both")))
	})

	t.Run("individual output to s3", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())
		require.NoError(t, p.prepareDestinations(&config.Workflow{Destinations: []config.Destination{s3}}, overlay("individual")))
	})

	t.Run("both mode with s3 only is allowed", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())
		require.NoError(t, p.prepareDestinations(&config.Workflow{Destinations: []config.Destination{s3}}, overlay("both")))
	})

	t.Run("collection mode with s3 only is refused up front", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())

		err := p.prepareDestinations(&config.Workflow{Destinations: []config.Destination{s3}}, overlay("collection"))

		require.Error(t, err)
		assert.Contains(t, err.Error(), "none of its destinations")
		assert.Contains(t, err.Error(), "individual")
	})

	t.Run("collection mode with a file destination too", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())
		require.NoError(t, p.prepareDestinations(&config.Workflow{Destinations: []config.Destination{s3, file}}, overlay("collection")))
	})

	t.Run("a bad destination fails before any attestor runs", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())

		err := p.prepareDestinations(&config.Workflow{Destinations: []config.Destination{{Type: "s3"}}}, overlay("individual"))

		require.Error(t, err)
		assert.Contains(t, err.Error(), "bucket is required")
	})
}

// individualOnly is a destination that refuses collections.
type individualOnly struct{ captureDestination }

func (d *individualOnly) Type() string              { return "individual-only" }
func (d *individualOnly) SupportsCollections() bool { return false }

func TestPersistCollection_RoutesOnlyToDestinationsThatStoreCollections(t *testing.T) {
	manager, both := newCaptureManager(t)
	only := &individualOnly{}
	require.NoError(t, manager.Add("individual-only", only))
	p := NewWorkflowPipeline("wf", nil, logger.NewNoop(), output.NewNoop())
	p.cachedCollection = &CollectionResult{
		BundleJSON: []byte(`{"bundle":true}`), StatementJSON: gitStatementJSON(t), WorkflowName: "wf",
	}

	require.NoError(t, p.persistCollection(context.Background(), manager, nil))
	require.NoError(t, p.persistIndividualAttestations(context.Background(), manager, []SignedResult{{
		BundleJSON: []byte(`{"bundle":true}`), StatementJSON: gitStatementJSON(t), AttestorName: "git",
	}}))

	require.Len(t, both.seen, 2, "the collection and the individual attestation")
	assert.True(t, both.seen[0].IsCollection)
	require.Len(t, only.seen, 1, "the individual-only destination gets the individual attestation, not the collection")
	assert.False(t, only.seen[0].IsCollection)
}

func TestPersistCollection_NoDestinationAcceptsIt(t *testing.T) {
	manager := destination.NewManager(nil, logger.NewNoop())
	only := &individualOnly{}
	require.NoError(t, manager.Add("individual-only", only))
	p := NewWorkflowPipeline("wf", nil, logger.NewNoop(), output.NewNoop())
	p.cachedCollection = &CollectionResult{
		BundleJSON: []byte(`{"bundle":true}`), StatementJSON: gitStatementJSON(t), WorkflowName: "wf",
	}

	err := p.persistCollection(context.Background(), manager, nil)

	require.NoError(t, err, "skipping is not a failure when output mode is both")
	assert.Empty(t, only.seen)
}

// persistOn builds a pipeline configured as the CLI would for --persist.
func persistOn(extra map[string]any) *BasePipeline {
	values := map[string]any{flags.RunPersist: true}
	maps.Copy(values, extra)
	return basePipeline(configWith(values))
}

func TestGetDestinationManager_DestinationSettingsNeedPersist(t *testing.T) {
	// --persist=false is "set", so the flag constraints let these through. The
	// pipeline must not: nothing would be written, and nobody would be told.
	conflicting := []struct {
		name     string
		values   map[string]any
		mentions []string
	}{
		{"destination", map[string]any{flags.RunDestination: "s3"}, []string{"--destination"}},
		{"destination settings", map[string]any{flags.RunDestinationSet: []string{"bucket=b"}}, []string{"--destination-set"}},
		{"both", map[string]any{flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket=b"}},
			[]string{"--destination", "--destination-set"}},
		{"destination file as well", map[string]any{flags.RunDestination: "file"}, []string{"--destination"}},
		{"template", map[string]any{flags.RunTemplate: "./out/${id}.json"}, []string{"--template"}},
		{"force", map[string]any{flags.RunForce: true}, []string{"--force"}},
		{"template and force", map[string]any{flags.RunTemplate: "./out/${id}.json", flags.RunForce: true},
			[]string{"--template", "--force"}},
		{"everything", map[string]any{
			flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket=b"},
			flags.RunTemplate: "./x", flags.RunForce: true,
		}, []string{"--destination", "--destination-set", "--template", "--force"}},
	}
	for _, tt := range conflicting {
		t.Run(tt.name, func(t *testing.T) {
			tt.values[flags.RunPersist] = false

			m, err := basePipeline(configWith(tt.values)).GetDestinationManager()

			require.Error(t, err)
			assert.Nil(t, m)
			assert.Contains(t, err.Error(), "persist is off")
			for _, flag := range tt.mentions {
				assert.Contains(t, err.Error(), flag)
			}
		})
	}

	t.Run("the message names only what was given", func(t *testing.T) {
		_, err := basePipeline(configWith(map[string]any{
			flags.RunPersist: false, flags.RunTemplate: "./x", flags.RunForce: true,
		})).GetDestinationManager()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "--template and --force")
		assert.NotContains(t, err.Error(), "--destination")
	})

	t.Run("force=false and an empty template are not settings", func(t *testing.T) {
		m, err := basePipeline(configWith(map[string]any{
			flags.RunPersist: false, flags.RunForce: false, flags.RunTemplate: "",
		})).GetDestinationManager()

		require.NoError(t, err)
		assert.Nil(t, m)
	})

	t.Run("persist never mentioned", func(t *testing.T) {
		_, err := basePipeline(configWith(map[string]any{flags.RunDestination: "s3"})).GetDestinationManager()
		require.Error(t, err)
	})

	t.Run("the same settings are fine once persist is on", func(t *testing.T) {
		_, err := persistOn(map[string]any{
			flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket=b"},
		}).GetDestinationManager()
		require.NoError(t, err)
	})

	t.Run("persist off and nothing else is not a conflict", func(t *testing.T) {
		m, err := basePipeline(configWith(map[string]any{flags.RunPersist: false})).GetDestinationManager()
		require.NoError(t, err)
		assert.Nil(t, m)
	})

	t.Run("a workflow's own destinations do not hide the conflict", func(t *testing.T) {
		p := basePipeline(configWith(map[string]any{flags.RunPersist: false, flags.RunDestination: "s3"}))
		require.NoError(t, p.UseDestinations([]config.Destination{{Type: "s3", Config: map[string]any{"bucket": "b"}}}))

		_, err := p.GetDestinationManager()

		require.Error(t, err, "a cached manager must not mask contradictory settings")
	})
}

func TestParseDestinationSettings_ConflictsAreRejected(t *testing.T) {
	t.Run("same key, different values", func(t *testing.T) {
		got, err := ParseDestinationSettings([]string{"bucket=SECRET-VALUE-1", "region=us-east-1", "bucket=SECRET-VALUE-2"})

		require.Error(t, err)
		assert.Nil(t, got)
		assert.Contains(t, err.Error(), `"bucket"`)
		assert.Contains(t, err.Error(), "more than once")
		assert.NotContains(t, err.Error(), "SECRET-VALUE", "the values must not be echoed")
	})

	t.Run("whitespace does not hide a difference", func(t *testing.T) {
		_, err := ParseDestinationSettings([]string{"bucket=a", " bucket = b "})
		require.Error(t, err)
	})

	t.Run("repeating the same value is harmless", func(t *testing.T) {
		got, err := ParseDestinationSettings([]string{"bucket=a", "bucket= a "})
		require.NoError(t, err)
		assert.Equal(t, map[string]any{"bucket": "a"}, got)
	})

	t.Run("through the CLI path", func(t *testing.T) {
		_, err := persistOn(map[string]any{
			flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket=first", "bucket=second"},
		}).GetDestinationManager()

		require.Error(t, err)
		assert.Contains(t, err.Error(), "more than once")
	})

	for _, bad := range []string{"bucket", "=b", "  =b", ""} {
		t.Run("malformed "+bad, func(t *testing.T) {
			_, err := ParseDestinationSettings([]string{bad})
			require.Error(t, err)
		})
	}
}

func TestGetDestinationManager_BadDestinationTypes(t *testing.T) {
	// Registered names are exact. A near miss must fail, not fall back to file.
	for _, typ := range []string{"S3", "File", " s3", "s3 ", "s3\n", "s4", "aws-s3", "ftp", "../file"} {
		t.Run(strings.TrimSpace(typ)+"/"+typ, func(t *testing.T) {
			m, err := persistOn(map[string]any{flags.RunDestination: typ}).GetDestinationManager()

			require.Error(t, err)
			assert.Nil(t, m)
		})
	}
}

func TestGetDestinationManager_ConflictingS3SettingsFromTheCLI(t *testing.T) {
	tests := []struct {
		name     string
		settings []string
		want     string
	}{
		{"no bucket", []string{"region=us-east-1"}, "bucket is required"},
		{"bucket is a path", []string{"bucket=a/b"}, "not a path or URL"},
		{"bucket is a url", []string{"bucket=s3://b"}, "not a path or URL"},
		{"bucket has a space", []string{"bucket=a b"}, "not a path or URL"},
		{"prefix escapes the bucket", []string{"bucket=b", "prefix=../other"}, "prefix"},
		{"prefix with an empty segment", []string{"bucket=b", "prefix=a//b"}, "prefix"},
		{"endpoint without a scheme", []string{"bucket=b", "endpoint=localhost:9000"}, "http or https"},
		{"endpoint with another scheme", []string{"bucket=b", "endpoint=ftp://h"}, "http or https"},
		{"endpoint without a host", []string{"bucket=b", "endpoint=http://"}, "http or https"},
		{"path_style is not a boolean", []string{"bucket=b", "path_style=maybe"}, "true or false"},
		{"max_object_size is not a number", []string{"bucket=b", "max_object_size=big"}, "whole number"},
		{"max_object_size is zero", []string{"bucket=b", "max_object_size=0"}, "max_object_size"},
		{"max_object_size is negative", []string{"bucket=b", "max_object_size=-5"}, "max_object_size"},
		{"max_object_size is a fraction", []string{"bucket=b", "max_object_size=1.5"}, "whole number"},
		{"timeout is not a duration", []string{"bucket=b", "timeout=soon"}, "duration"},
		{"timeout is zero", []string{"bucket=b", "timeout=0s"}, "timeout"},
		{"timeout is negative", []string{"bucket=b", "timeout=-1s"}, "timeout"},
		{"algorithms names an unsupported digest", []string{"bucket=b", "algorithms=sha1"}, "unsupported digest name"},
		{"algorithms mixes good and bad", []string{"bucket=b", "algorithms=gitCommit,md5"}, "unsupported digest name"},
		{"unknown setting", []string{"bucket=b", "bukcet=b"}, "unknown setting bukcet"},
		{"credentials are not a setting", []string{"bucket=b", "secret_key=x"}, "no credential settings"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := persistOn(map[string]any{
				flags.RunDestination: "s3", flags.RunDestinationSet: tt.settings,
			}).GetDestinationManager()

			require.Error(t, err)
			assert.Nil(t, m)
			assert.Contains(t, err.Error(), tt.want)
		})
	}
}

func TestUseDestinations_ConflictsAreRejected(t *testing.T) {
	s3 := map[string]any{"bucket": "b"}

	t.Run("two entries with the same explicit name", func(t *testing.T) {
		err := basePipeline(configWith(nil)).UseDestinations([]config.Destination{
			{Name: "main", Type: "s3", Config: s3},
			{Name: "main", Type: "file"},
		})

		require.Error(t, err)
		assert.Contains(t, err.Error(), "main")
	})

	t.Run("a default name never takes one the user chose, in either order", func(t *testing.T) {
		for name, entries := range map[string][]config.Destination{
			"unnamed first": {{Type: "s3", Config: s3}, {Name: "s3", Type: "file"}},
			"named first":   {{Name: "s3", Type: "file"}, {Type: "s3", Config: s3}},
		} {
			p := basePipeline(configWith(nil))

			require.NoError(t, p.UseDestinations(entries), name)

			assert.Equal(t, []string{"s3", "s3-2"}, sorted(p.destManager.ListDestinations()), name)
			assert.Equal(t, "file", p.destManager.GetDestination("s3").Type(), "%s: the explicit name keeps its destination", name)
		}
	})

	t.Run("an entry with no type", func(t *testing.T) {
		err := basePipeline(configWith(nil)).UseDestinations([]config.Destination{{Config: s3}})
		require.ErrorIs(t, err, destination.ErrDestinationNotFound)
	})

	t.Run("one bad entry rejects the lot", func(t *testing.T) {
		p := basePipeline(configWith(nil))

		err := p.UseDestinations([]config.Destination{
			{Type: "s3", Config: s3},
			{Type: "s3", Config: map[string]any{"bucket": ""}},
		})

		require.Error(t, err)
		assert.Nil(t, p.destManager, "no half-built manager is left behind")
	})
}

func TestUseDestinations_FileDestinationConflicts(t *testing.T) {
	// The file destination's own rules, reached through a workflow.
	tests := []struct {
		name   string
		config map[string]any
		want   string
	}{
		{"aggregate with a per-attestation path", map[string]any{"aggregate": true, "path": "./out/${id}.json"}, "aggregate"},
		{"aggregate with the default path", map[string]any{"aggregate": true}, "aggregate"},
		{"unknown compression", map[string]any{"compression": "rot13"}, "compression"},
		{"unknown format", map[string]any{"format": "xml"}, "format"},
		{"permissions that are not octal", map[string]any{"permissions": "9999"}, "permission"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := basePipeline(configWith(nil)).UseDestinations([]config.Destination{{Type: "file", Config: tt.config}})

			require.Error(t, err)
			assert.Contains(t, strings.ToLower(err.Error()), tt.want)
		})
	}

	t.Run("valid file settings are accepted", func(t *testing.T) {
		err := basePipeline(configWith(nil)).UseDestinations([]config.Destination{
			{Type: "file", Config: map[string]any{"path": "./out/${attestor}/${id}.json", "compression": "gzip", "permissions": "0600"}},
		})
		require.NoError(t, err)
	})
}

func TestPrepareDestinations_OutputModeConflicts(t *testing.T) {
	s3 := config.Destination{Type: "s3", Config: map[string]any{"bucket": "b"}}
	overlay := func(mode string) config.ConfigurationIface { return configWith(map[string]any{flags.OutputMode: mode}) }

	t.Run("collection-only output cannot go to s3 alone", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())
		err := p.prepareDestinations(&config.Workflow{Destinations: []config.Destination{s3}}, overlay("collection"))
		require.Error(t, err)
	})

	t.Run("nor two s3 destinations", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())
		err := p.prepareDestinations(
			&config.Workflow{Destinations: []config.Destination{s3, {Name: "second", Type: "s3", Config: map[string]any{"bucket": "c"}}}},
			overlay("collection"))
		require.Error(t, err)
	})

	t.Run("nor --persist --destination s3 from the config file", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(map[string]any{
			flags.RunPersist: true, flags.RunDestination: "s3", flags.RunDestinationSet: []string{"bucket=b"},
		}), logger.NewNoop(), output.NewNoop())
		err := p.prepareDestinations(&config.Workflow{}, overlay("collection"))
		require.Error(t, err)
	})

	t.Run("a destination that takes collections makes it valid", func(t *testing.T) {
		p := NewWorkflowPipeline("w", configWith(nil), logger.NewNoop(), output.NewNoop())
		file := config.Destination{Type: "file", Config: map[string]any{"path": "./o/${id}.json"}}
		require.NoError(t, p.prepareDestinations(&config.Workflow{Destinations: []config.Destination{s3, file}}, overlay("collection")))
	})
}
