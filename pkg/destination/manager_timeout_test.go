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
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/logger"
)

// patientStub states a limit of its own for one write, and records how much
// time the manager left it.
type patientStub struct {
	*stubDestination
	limit time.Duration

	mu        sync.Mutex
	remaining time.Duration
}

func (p *patientStub) WriteTimeout() time.Duration { return p.limit }

func (p *patientStub) Write(ctx context.Context, _ *Attestation) (*WriteResult, error) {
	deadline, ok := ctx.Deadline()
	p.mu.Lock()
	defer p.mu.Unlock()
	if ok {
		p.remaining = time.Until(deadline)
	}
	return &WriteResult{Location: p.typ}, nil
}

func (p *patientStub) timeLeft() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.remaining
}

// With the defaults, 3 attempts of 30s, 1s and 2s of backoff, and 5s of slack.
const defaultBudget = 98 * time.Second

func TestManager_CalculateTimeout(t *testing.T) {
	plain := stubDestination{typ: "plain"}
	// A 3 minute limit: 3 attempts, 1s + 2s of backoff, 5s of slack.
	threeMinutes := &patientStub{stubDestination: &stubDestination{typ: "slow"}, limit: 3 * time.Minute}
	const threeMinuteBudget = 3*3*time.Minute + 3*time.Second

	tests := []struct {
		name     string
		dests    map[string]Destination
		parallel bool
		want     time.Duration
	}{
		{"a destination with no limit of its own keeps the default", map[string]Destination{"a": plain}, false, defaultBudget},
		{"a limit longer than the default is honored", map[string]Destination{"a": threeMinutes}, false,
			threeMinuteBudget + writeBuffer},
		{
			"a limit shorter than the default does not shrink it",
			map[string]Destination{"a": &patientStub{stubDestination: &stubDestination{typ: "quick"}, limit: time.Second}},
			false, defaultBudget,
		},
		{"sequential destinations add up", map[string]Destination{"a": threeMinutes, "b": threeMinutes, "c": plain}, false,
			2*threeMinuteBudget + (defaultBudget - writeBuffer) + writeBuffer},
		{"parallel destinations overlap: the slowest decides", map[string]Destination{"a": threeMinutes, "b": plain}, true,
			threeMinuteBudget + writeBuffer},
	}
	m := NewManager(nil, logger.NewNoop())
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, m.calculateTimeout(tt.dests, tt.parallel))
		})
	}
}

// The deadline a destination really gets must cover its own limit across the
// manager's attempts: --destination-set timeout=3m must not be cut off after
// the default 98 seconds.
func TestManager_WriteLeavesADestinationItsOwnTimeout(t *testing.T) {
	for _, parallel := range []bool{false, true} {
		slow := &patientStub{stubDestination: &stubDestination{typ: "slow"}, limit: 3 * time.Minute}
		plain := &patientStub{stubDestination: &stubDestination{typ: "plain"}}
		m := NewManager(nil, logger.NewNoop())
		require.NoError(t, m.Add("slow", slow))
		require.NoError(t, m.Add("plain", plain))

		_, err := m.Write(t.Context(), &Attestation{ID: "a"}, WriteOptions{Parallel: parallel, FailurePolicy: FailurePolicyFailFast})
		require.NoError(t, err)

		assert.Greater(t, slow.timeLeft(), 9*time.Minute, "parallel=%v: three attempts of three minutes fit", parallel)
		assert.Greater(t, plain.timeLeft(), 90*time.Second, "parallel=%v", parallel)
	}
}

func TestManager_WriteTimeoutOptionStillWins(t *testing.T) {
	slow := &patientStub{stubDestination: &stubDestination{typ: "slow"}, limit: 3 * time.Minute}
	m := NewManager(nil, logger.NewNoop())
	require.NoError(t, m.Add("slow", slow))

	_, err := m.Write(t.Context(), &Attestation{ID: "a"}, WriteOptions{Timeout: time.Minute})
	require.NoError(t, err)
	assert.LessOrEqual(t, slow.timeLeft(), time.Minute, "an explicit timeout is not stretched")
}
