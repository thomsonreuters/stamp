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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/thomsonreuters/stamp/pkg/logger"
)

// stubDestination is the smallest Destination: it stores nothing.
type stubDestination struct{ typ string }

func (s stubDestination) Type() string        { return s.typ }
func (s stubDestination) Name() string        { return s.typ }
func (s stubDestination) Description() string { return s.typ }
func (s stubDestination) Write(context.Context, *Attestation) (*WriteResult, error) {
	return &WriteResult{Location: s.typ}, nil
}
func (s stubDestination) WriteBatch(context.Context, []*Attestation, WriteOptions) ([]*WriteResult, error) {
	return nil, nil
}
func (s stubDestination) ValidateConfig(map[string]any) error { return nil }
func (s stubDestination) Configure(map[string]any) error      { return nil }
func (s stubDestination) HealthCheck(context.Context) error   { return nil }
func (s stubDestination) GetConfigSchema() []ConfigField      { return nil }
func (s stubDestination) Close(context.Context) error         { return nil }
func (s stubDestination) SupportsAggregate() bool             { return false }

// individualStub also says it does not store collections.
type individualStub struct{ stubDestination }

func (individualStub) SupportsCollections() bool { return false }

// collectionStub says it does.
type collectionStub struct{ stubDestination }

func (collectionStub) SupportsCollections() bool { return true }

func TestSupportsCollections(t *testing.T) {
	assert.True(t, SupportsCollections(stubDestination{typ: "plain"}), "a destination that does not say is assumed to store them")
	assert.True(t, SupportsCollections(collectionStub{stubDestination{typ: "c"}}))
	assert.False(t, SupportsCollections(individualStub{stubDestination{typ: "i"}}))
}

func TestManager_CollectionDestinations(t *testing.T) {
	m := NewManager(nil, logger.NewNoop())
	require.NoError(t, m.Add("zeta", stubDestination{typ: "plain"}))
	require.NoError(t, m.Add("alpha", collectionStub{stubDestination{typ: "c"}}))
	require.NoError(t, m.Add("only-individual", individualStub{stubDestination{typ: "i"}}))

	assert.Equal(t, []string{"alpha", "zeta"}, m.CollectionDestinations(), "sorted, and without the individual-only destination")
}

func TestManager_CollectionDestinations_None(t *testing.T) {
	m := NewManager(nil, logger.NewNoop())
	require.NoError(t, m.Add("only-individual", individualStub{stubDestination{typ: "i"}}))

	assert.Empty(t, m.CollectionDestinations())
	assert.NotNil(t, m.CollectionDestinations())
}

func TestManager_WriteHonoursSelectedDestinations(t *testing.T) {
	m := NewManager(nil, logger.NewNoop())
	require.NoError(t, m.Add("a", collectionStub{stubDestination{typ: "a"}}))
	require.NoError(t, m.Add("b", individualStub{stubDestination{typ: "b"}}))

	res, err := m.Write(context.Background(), &Attestation{ID: "x"}, WriteOptions{
		FailurePolicy: FailurePolicyFailFast,
		Destinations:  m.CollectionDestinations(),
	})

	require.NoError(t, err)
	assert.Contains(t, res.Successful, "a")
	assert.NotContains(t, res.Successful, "b", "the destination that refuses collections is not written to")
}
