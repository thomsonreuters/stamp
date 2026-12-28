// Copyright 2026 Thomson Reuters
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pipeline

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/destination"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/output"
)

// captureDestination records the attestations it receives.
type captureDestination struct {
	mu   sync.Mutex
	seen []*destination.Attestation
}

func (c *captureDestination) Type() string        { return "capture" }
func (c *captureDestination) Name() string        { return "capture" }
func (c *captureDestination) Description() string { return "captures attestations in memory" }

func (c *captureDestination) Write(_ context.Context, a *destination.Attestation) (*destination.WriteResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, a)
	return &destination.WriteResult{Location: "memory://" + a.ID}, nil
}

func (c *captureDestination) WriteBatch(
	ctx context.Context, as []*destination.Attestation, _ destination.WriteOptions,
) ([]*destination.WriteResult, error) {
	results := make([]*destination.WriteResult, 0, len(as))
	for _, a := range as {
		r, err := c.Write(ctx, a)
		if err != nil {
			return results, err
		}
		results = append(results, r)
	}
	return results, nil
}

func (c *captureDestination) ValidateConfig(map[string]any) error { return nil }
func (c *captureDestination) Configure(map[string]any) error      { return nil }
func (c *captureDestination) HealthCheck(context.Context) error   { return nil }
func (c *captureDestination) GetConfigSchema() []destination.ConfigField {
	return nil
}
func (c *captureDestination) Close(context.Context) error { return nil }
func (c *captureDestination) SupportsAggregate() bool     { return false }

func newCaptureManager(t *testing.T) (*destination.Manager, *captureDestination) {
	t.Helper()
	manager := destination.NewManager(nil, logger.NewNoop())
	capture := &captureDestination{}
	require.NoError(t, manager.Add("capture", capture))
	return manager, capture
}

func gitStatementJSON(t *testing.T) []byte {
	t.Helper()
	stmt, err := intoto.NewStatement("https://example.com/predicate/v1", map[string]any{"k": "v"},
		[]intoto.Subject{{
			Name:   "git+https://example.com/repo@abc",
			Digest: map[string]string{"sha1": "abc", "gitCommit": "abc"},
		}})
	require.NoError(t, err)
	data, err := stmt.ToJSON()
	require.NoError(t, err)
	return data
}

func TestSubjectsFromStatement(t *testing.T) {
	subjects, err := SubjectsFromStatement(gitStatementJSON(t))

	require.NoError(t, err)
	require.Len(t, subjects, 1)
	assert.Equal(t, "abc", subjects[0].Digest["gitCommit"])
	assert.Equal(t, "abc", subjects[0].Digest["sha1"])
}

func TestSubjectsFromStatement_InvalidJSON(t *testing.T) {
	subjects, err := SubjectsFromStatement([]byte("not json"))

	require.Error(t, err)
	assert.Nil(t, subjects)
}

func TestPersistIndividualAttestations_PopulatesSubjects(t *testing.T) {
	manager, capture := newCaptureManager(t)
	p := NewWorkflowPipeline("wf", nil, logger.NewNoop(), output.NewNoop())

	err := p.persistIndividualAttestations(context.Background(), manager, []SignedResult{{
		BundleJSON:    []byte(`{"bundle":true}`),
		StatementJSON: gitStatementJSON(t),
		AttestorName:  "git",
		PredicateType: "https://example.com/predicate/v1",
	}})

	require.NoError(t, err)
	require.Len(t, capture.seen, 1)
	require.Len(t, capture.seen[0].Subjects, 1)
	assert.Equal(t, "abc", capture.seen[0].Subjects[0].Digest["gitCommit"])
	assert.False(t, capture.seen[0].IsCollection, "an individual attestation is not a collection")
}

func TestPersistIndividualAttestations_InvalidStatement(t *testing.T) {
	manager, capture := newCaptureManager(t)
	p := NewWorkflowPipeline("wf", nil, logger.NewNoop(), output.NewNoop())

	err := p.persistIndividualAttestations(context.Background(), manager, []SignedResult{{
		BundleJSON:    []byte(`{"bundle":true}`),
		StatementJSON: []byte("not json"),
		AttestorName:  "git",
	}})

	require.Error(t, err)
	assert.Empty(t, capture.seen)
}

func TestPersistCollection_PopulatesUnionOfSubjects(t *testing.T) {
	manager, capture := newCaptureManager(t)
	p := NewWorkflowPipeline("wf", nil, logger.NewNoop(), output.NewNoop())
	statement := gitStatementJSON(t)
	p.cachedCollection = &CollectionResult{
		BundleJSON:    []byte(`{"bundle":true}`),
		StatementJSON: statement,
		WorkflowName:  "wf",
	}

	err := p.persistCollection(context.Background(), manager, nil)

	require.NoError(t, err)
	require.Len(t, capture.seen, 1)
	require.Len(t, capture.seen[0].Subjects, 1)
	assert.Equal(t, "git+https://example.com/repo@abc", capture.seen[0].Subjects[0].Name)
	assert.True(t, capture.seen[0].IsCollection, "destinations that refuse collections need this flag")
	assert.Equal(t, "wf", capture.seen[0].CollectionName)
}

func TestS3DestinationIsRegistered(t *testing.T) {
	assert.True(t, destination.IsRegistered("s3"))
	assert.True(t, destination.IsRegistered("file"))
}
