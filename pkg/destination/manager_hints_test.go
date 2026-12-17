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

package destination

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/logger"
)

// warnings records the warnings the manager logs.
type warnings struct {
	logger.Logger

	mu   sync.Mutex
	logs [][]any
}

func (w *warnings) WarnContext(_ context.Context, _ string, args ...any) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.logs = append(w.logs, args)
}

func (w *warnings) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.logs)
}

// hintingStub writes successfully and says it dropped hints.
type hintingStub struct {
	*stubDestination
	dropped string
}

func (h hintingStub) Write(context.Context, *Attestation) (*WriteResult, error) {
	result := &WriteResult{Location: h.typ, Metadata: map[string]string{}}
	if h.dropped != "" {
		result.Metadata[MetadataHintsDropped] = h.dropped
	}
	return result, nil
}

func TestManager_WarnsWhenADestinationDroppedHints(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		log := &warnings{Logger: logger.NewNoop()}
		m := NewManager(nil, log)
		require.NoError(t, m.Add("lossy", hintingStub{&stubDestination{typ: "s3"}, "predicate-type (too_large)"}))
		require.NoError(t, m.Add("clean", hintingStub{&stubDestination{typ: "file"}, ""}))

		result, err := m.Write(t.Context(), &Attestation{ID: "a"}, WriteOptions{Parallel: parallel, FailurePolicy: FailurePolicyFailFast})

		require.NoError(t, err, "the write succeeded")
		assert.Len(t, result.Successful, 2)
		require.Equal(t, 1, log.count(), "parallel=%v: one warning, for the destination that lost a hint", parallel)
		assert.Contains(t, log.logs[0], "predicate-type (too_large)")
		assert.Contains(t, log.logs[0], "lossy")
	}
}
