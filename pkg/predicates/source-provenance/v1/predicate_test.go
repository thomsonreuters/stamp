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

package v1

import (
	"encoding/json"
	"strings"
	"testing"

	jsonschemavalidator "github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/predicates/sourcecommon"
)

func TestPredicate_RoundTrip(t *testing.T) {
	predicate := validPredicate()

	data, err := json.Marshal(predicate)
	require.NoError(t, err)

	var got Predicate
	require.NoError(t, json.Unmarshal(data, &got))
	assert.Equal(t, predicate, got)
	require.NoError(t, got.Validate())
}

func TestPredicate_ValidateParentShapes(t *testing.T) {
	t.Run("promotion has one reviewed head", func(t *testing.T) {
		predicate := validPredicate()
		require.NoError(t, predicate.Validate())
	})

	t.Run("integration has reviewed head and continuity parent", func(t *testing.T) {
		predicate := validPredicate()
		predicate.ReviewedParentRevisions = append(predicate.ReviewedParentRevisions, ParentRevision{
			URI:    "git+https://github.com/acme/widget-svc@refs/heads/dev",
			Digest: map[string]string{"gitCommit": strings.Repeat("e", 40)},
			Annotations: map[string]any{
				ParentRoleAnnotation: ParentRoleContinuityParent,
			},
		})
		require.NoError(t, predicate.Validate())
	})
}

func TestPredicate_ValidateRejectsInvalidParentEdges(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Predicate)
	}{
		{
			name: "missing reviewed head",
			mutate: func(p *Predicate) {
				p.ReviewedParentRevisions[0].Annotations = map[string]any{
					ParentRoleAnnotation: ParentRoleContinuityParent,
				}
			},
		},
		{
			name: "duplicate reviewed head",
			mutate: func(p *Predicate) {
				p.ReviewedParentRevisions = append(p.ReviewedParentRevisions, p.ReviewedParentRevisions[0])
			},
		},
		{
			name: "multiple continuity parents",
			mutate: func(p *Predicate) {
				parent := ParentRevision{
					URI:    "git+https://github.com/acme/widget-svc@refs/heads/dev",
					Digest: map[string]string{"gitCommit": strings.Repeat("d", 40)},
					Annotations: map[string]any{
						ParentRoleAnnotation: ParentRoleContinuityParent,
					},
				}
				p.ReviewedParentRevisions = append(p.ReviewedParentRevisions, parent)
				parent.Digest = map[string]string{"gitCommit": strings.Repeat("e", 40)}
				p.ReviewedParentRevisions = append(p.ReviewedParentRevisions, parent)
			},
		},
		{
			name: "self reference",
			mutate: func(p *Predicate) {
				p.ReviewedParentRevisions[0].Digest = map[string]string{
					"gitCommit": p.MergedRevision.Digest["gitCommit"],
				}
			},
		},
		{
			name: "unsupported role",
			mutate: func(p *Predicate) {
				p.ReviewedParentRevisions[0].Annotations = map[string]any{
					ParentRoleAnnotation: "other",
				}
			},
		},
		{
			name: "malformed role",
			mutate: func(p *Predicate) {
				p.ReviewedParentRevisions[0].Annotations = map[string]any{
					ParentRoleAnnotation: true,
				}
			},
		},
		{
			name: "invalid parent URI",
			mutate: func(p *Predicate) {
				p.ReviewedParentRevisions[0].URI = "https://github.com/acme/widget-svc"
			},
		},
		{
			name: "invalid parent digest",
			mutate: func(p *Predicate) {
				p.ReviewedParentRevisions[0].Digest = map[string]string{"gitCommit": "bad"}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			predicate := validPredicate()
			tt.mutate(&predicate)
			require.ErrorIs(t, predicate.Validate(), ErrInvalidPredicate)
		})
	}
}

func TestPredicate_ValidateRejectsInvalidClaimsAndControls(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Predicate)
	}{
		{name: "unknown claimed tier", mutate: func(p *Predicate) { p.ClaimedTier = "tier0" }},
		{name: "negative actual approvals", mutate: func(p *Predicate) { p.ActualApprovals = -1 }},
		{name: "negative claimed approvals", mutate: func(p *Predicate) { p.ClaimedRequiredApprovals = -1 }},
		{name: "negative observed approvals", mutate: func(p *Predicate) { p.ObservedRequiredApprovals = -1 }},
		{name: "observed approval mismatch", mutate: func(p *Predicate) { p.ObservedRequiredApprovals++ }},
		{name: "missing bypass actors", mutate: func(p *Predicate) { p.ObservedControls.BypassActors = nil }},
		{name: "non-UTC mergedAt", mutate: func(p *Predicate) { p.MergedAt = "2026-05-01T10:14:00+01:00" }},
		{name: "unknown UTC offset mergedAt", mutate: func(p *Predicate) { p.MergedAt = "2026-05-01T09:14:00-00:00" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			predicate := validPredicate()
			tt.mutate(&predicate)
			require.ErrorIs(t, predicate.Validate(), ErrInvalidPredicate)
		})
	}
}

func TestSchema_ValidatesPredicateAndRequiredClaims(t *testing.T) {
	schemaData, err := json.Marshal(Schema())
	require.NoError(t, err)
	var schemaDocument any
	require.NoError(t, json.Unmarshal(schemaData, &schemaDocument))

	const schemaURI = "https://attestations.thomsonreuters.com/source-provenance/v1/schema.json"
	compiler := jsonschemavalidator.NewCompiler()
	compiler.AssertFormat()
	require.NoError(t, compiler.AddResource(schemaURI, schemaDocument))
	schema, err := compiler.Compile(schemaURI)
	require.NoError(t, err)

	validData, err := json.Marshal(validPredicate())
	require.NoError(t, err)
	var validInstance map[string]any
	require.NoError(t, json.Unmarshal(validData, &validInstance))
	require.NoError(t, schema.Validate(validInstance))

	integration := validPredicate()
	integration.ReviewedParentRevisions = append(integration.ReviewedParentRevisions, ParentRevision{
		URI:    "git+https://github.com/acme/widget-svc@refs/heads/dev",
		Digest: map[string]string{"gitCommit": strings.Repeat("e", 40)},
		Annotations: map[string]any{
			ParentRoleAnnotation: ParentRoleContinuityParent,
		},
	})
	integrationData, err := json.Marshal(integration)
	require.NoError(t, err)
	var integrationInstance map[string]any
	require.NoError(t, json.Unmarshal(integrationData, &integrationInstance))
	require.NoError(t, schema.Validate(integrationInstance))

	for _, field := range []string{
		"mergedRevision",
		"mergeStrategy",
		"reviewedParentRevisions",
		"pullRequest",
		"mergedBy",
		"mergedAt",
		"actualApprovals",
		"claimedTier",
		"claimedRequiredApprovals",
		"observedRequiredApprovals",
		"observedControls",
	} {
		t.Run("missing "+field, func(t *testing.T) {
			instance := cloneMap(t, validInstance)
			delete(instance, field)
			require.Error(t, schema.Validate(instance))
		})
	}

	t.Run("unknown field", func(t *testing.T) {
		instance := cloneMap(t, validInstance)
		instance["unexpected"] = true
		require.Error(t, schema.Validate(instance))
	})

	t.Run("unsupported merge strategy", func(t *testing.T) {
		instance := cloneMap(t, validInstance)
		instance["mergeStrategy"] = "fast-forward"
		require.Error(t, schema.Validate(instance))
	})

	t.Run("unsupported parent role", func(t *testing.T) {
		predicate := integration
		predicate.ReviewedParentRevisions = append([]ParentRevision(nil), integration.ReviewedParentRevisions...)
		predicate.ReviewedParentRevisions[1].Annotations = map[string]any{ParentRoleAnnotation: "other"}
		data, marshalErr := json.Marshal(predicate)
		require.NoError(t, marshalErr)
		var instance map[string]any
		require.NoError(t, json.Unmarshal(data, &instance))
		require.Error(t, schema.Validate(instance))
	})
}

func TestBuildStatement_BindsMergedRevision(t *testing.T) {
	predicate := validPredicate()
	statement, err := BuildStatement(predicate, "https://github.com/acme/widget-svc")
	require.NoError(t, err)
	require.NoError(t, statement.Validate())

	assert.Equal(t, intoto.StatementType, statement.Type)
	assert.Equal(t, PredicateURI, statement.PredicateType)
	require.Len(t, statement.Subject, 1)
	assert.Equal(t, "https://github.com/acme/widget-svc@refs/heads/prod", statement.Subject[0].Name)
	assert.Equal(t, predicate.MergedRevision.Digest, statement.Subject[0].Digest)
}

func validPredicate() Predicate {
	return Predicate{
		MergedRevision: MergedRevision{
			Ref:    "refs/heads/prod",
			Digest: map[string]string{"gitCommit": strings.Repeat("c", 40)},
		},
		MergeStrategy: MergeStrategySquash,
		ReviewedParentRevisions: []ParentRevision{{
			URI:    "git+https://github.com/acme/widget-svc@refs/heads/dev",
			Digest: map[string]string{"gitCommit": strings.Repeat("d", 40)},
		}},
		PullRequest:               "https://github.com/acme/widget-svc/pull/512",
		MergedBy:                  "carol",
		MergedAt:                  "2026-05-01T09:14:00Z",
		ActualApprovals:           2,
		ClaimedTier:               sourcecommon.ControlTierTier2,
		ClaimedRequiredApprovals:  2,
		ObservedRequiredApprovals: 2,
		ObservedControls: sourcecommon.ObservedControls{
			RequiredApprovals: 2,
			BypassActors:      []sourcecommon.BypassActor{},
		},
	}
}

func cloneMap(t *testing.T, input map[string]any) map[string]any {
	t.Helper()
	data, err := json.Marshal(input)
	require.NoError(t, err)
	var output map[string]any
	require.NoError(t, json.Unmarshal(data, &output))
	return output
}
