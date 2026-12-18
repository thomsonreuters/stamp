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
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/destination"
	"github.com/thomsonreuters/stamp/pkg/intoto"
)

// s3Recorder is a minimal S3 that accepts every write and remembers the keys.
type s3Recorder struct {
	mu   sync.Mutex
	keys []string
}

func (s *s3Recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		s.mu.Lock()
		s.keys = append(s.keys, strings.TrimPrefix(r.URL.Path, "/"))
		s.mu.Unlock()
		w.Header().Set("ETag", `"x"`)
	}
	w.WriteHeader(http.StatusOK)
}

func (s *s3Recorder) stored() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.keys...)
}

const gitCommitSHA = "1111111111111111111111111111111111111111"

// From the command line to a write: `--persist --destination s3
// --destination-set timeout=3m ...` must give the manager enough time for the
// destination's own limit, and the write must still reach the store.
func TestPersistToS3_ConfiguredTimeoutReachesTheManagerBudget(t *testing.T) {
	recorder := &s3Recorder{}
	server := httptest.NewServer(recorder)
	t.Cleanup(server.Close)
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	tests := []struct {
		name     string
		settings []string
		want     time.Duration
	}{
		// 3 attempts of 30s, 1s and 2s of backoff, 5s of slack.
		{"no timeout setting keeps the default budget", nil, 98 * time.Second},
		{"a timeout shorter than the default does not shrink it", []string{"timeout=10s"}, 98 * time.Second},
		// 3 attempts of 3m, 1s and 2s of backoff, 5s of slack.
		{"timeout=3m", []string{"timeout=3m"}, 9*time.Minute + 8*time.Second},
		{"timeout=90s", []string{"timeout=90s"}, 3*90*time.Second + 8*time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			settings := append([]string{"bucket=evidence", "endpoint=" + server.URL, "path_style=true"}, tt.settings...)
			manager, err := persistOn(map[string]any{
				flags.RunDestination: "s3", flags.RunDestinationSet: settings,
			}).GetDestinationManager()
			require.NoError(t, err)
			require.NotNil(t, manager)

			assert.Equal(t, tt.want, manager.WriteTimeout(destination.WriteOptions{}))

			before := len(recorder.stored())
			result, err := manager.Write(t.Context(), &destination.Attestation{
				ID:     "a",
				Bundle: []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`),
				Subjects: []intoto.Subject{
					{Name: "repo", Digest: map[string]string{"gitCommit": gitCommitSHA}},
				},
			}, destination.WriteOptions{FailurePolicy: destination.FailurePolicyFailFast})
			require.NoError(t, err)
			require.Len(t, result.Successful, 1)
			assert.Len(t, recorder.stored(), before+1, "the bundle reached the store")
		})
	}
}

// Two destinations written one after the other need both budgets.
func TestUseDestinations_TimeoutsOfSequentialS3DestinationsAddUp(t *testing.T) {
	s3 := func(timeout string) map[string]any { return map[string]any{"bucket": "b", "timeout": timeout} }
	p := basePipeline(configWith(nil))
	require.NoError(t, p.UseDestinations([]config.Destination{
		{Type: "s3", Name: "primary", Config: s3("3m")},
		{Type: "s3", Name: "mirror", Config: s3("1m")},
	}))
	manager, err := p.GetDestinationManager()
	require.NoError(t, err)

	perAttempt := func(d time.Duration) time.Duration { return 3*d + 3*time.Second }
	assert.Equal(t, perAttempt(3*time.Minute)+perAttempt(time.Minute)+5*time.Second,
		manager.WriteTimeout(destination.WriteOptions{}))
	assert.Equal(t, perAttempt(3*time.Minute)+5*time.Second,
		manager.WriteTimeout(destination.WriteOptions{Parallel: true}), "in parallel, the slowest decides")
	assert.Equal(t, perAttempt(time.Minute)+5*time.Second,
		manager.WriteTimeout(destination.WriteOptions{Destinations: []string{"mirror"}}), "only the destinations selected count")
}
