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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/destination"
	"github.com/thomsonreuters/stamp/pkg/intoto"
)

// prefixScopedS3 is an S3 whose writer role may put only under gitCommit/.
type prefixScopedS3 struct {
	mu     sync.Mutex
	stored []string
	denied []string
}

func (s *prefixScopedS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.WriteHeader(http.StatusOK)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/")
	s.mu.Lock()
	defer s.mu.Unlock()
	if !strings.HasPrefix(strings.TrimPrefix(key, "evidence/"), "gitCommit/") {
		s.denied = append(s.denied, key)
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<Error><Code>AccessDenied</Code><Message>Access Denied</Message></Error>`))
		return
	}
	s.stored = append(s.stored, key)
	w.Header().Set("ETag", `"x"`)
	w.WriteHeader(http.StatusOK)
}

// An unset `algorithms` means every digest the statement carries. That is the
// default for every role, including one limited to a single prefix: the
// destination does not guess permissions. Such a role must say so with
// `algorithms`, and without it the write fails part-way. These tests pin that,
// from the command-line settings to the requests the bucket sees.
func TestPersistToS3_UnsetAlgorithmsWritesEveryDigest(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")

	// A git attestation: the commit, and a sha256 of it.
	att := &destination.Attestation{
		ID:     "a",
		Bundle: []byte(`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json"}`),
		Subjects: []intoto.Subject{
			{Name: "repo", Digest: map[string]string{"gitCommit": gitCommitSHA, "sha256": strings.Repeat("a", 64)}},
		},
	}
	write := func(t *testing.T, server *prefixScopedS3, extra ...string) error {
		t.Helper()
		ts := httptest.NewServer(server)
		t.Cleanup(ts.Close)
		settings := append([]string{"bucket=evidence", "endpoint=" + ts.URL, "path_style=true"}, extra...)
		manager, err := persistOn(map[string]any{
			flags.RunDestination: "s3", flags.RunDestinationSet: settings,
		}).GetDestinationManager()
		require.NoError(t, err)
		_, err = manager.Write(t.Context(), att, destination.WriteOptions{FailurePolicy: destination.FailurePolicyFailFast})
		return err
	}

	t.Run("unset: both digests are attempted, and the role's denial is final", func(t *testing.T) {
		server := &prefixScopedS3{}

		err := write(t, server)

		require.Error(t, err, "the write fails: the role may not write under sha256/")
		assert.Len(t, server.denied, 1, "a denial is not retried")
		assert.Contains(t, server.denied[0], "sha256/")
		assert.Len(t, server.stored, 1, "the digest written before the denial stays stored")
		assert.Contains(t, server.stored[0], "gitCommit/")
	})

	t.Run("algorithms=gitCommit: the other digest is never attempted", func(t *testing.T) {
		server := &prefixScopedS3{}

		err := write(t, server, "algorithms=gitCommit")

		require.NoError(t, err)
		assert.Empty(t, server.denied, "no request is made under a prefix the role may not write")
		assert.Len(t, server.stored, 1)
	})

	t.Run("an explicit empty list is the same as unset", func(t *testing.T) {
		server := &prefixScopedS3{}

		err := write(t, server, "algorithms=")

		require.Error(t, err)
		assert.Len(t, server.denied, 1)
	})
}
