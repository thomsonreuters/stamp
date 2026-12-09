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

package github

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseBranchControlsAggregatesRulesets(t *testing.T) {
	rulesets := []Object{
		{
			"id": json.Number("12"),
			"rules": []any{
				Object{"type": "required_linear_history"},
				Object{"type": "non_fast_forward"},
				Object{"type": "pull_request", "parameters": Object{
					"required_approving_review_count": json.Number("2"),
					"require_code_owner_review":       true,
					"dismiss_stale_reviews_on_push":   true,
				}},
			},
			"bypass_actors": []any{Object{
				"actor_id":    json.Number("34"),
				"actor_type":  "Team",
				"bypass_mode": "always",
			}},
		},
		{
			"id": json.Number("13"),
			"rules": []any{
				Object{"type": "pull_request", "parameters": Object{
					"required_approving_review_count": json.Number("3"),
					"require_code_owner_review":       false,
					"dismiss_stale_reviews_on_push":   false,
				}},
			},
			"bypass_actors": []any{Object{
				"actor_id":    json.Number("56"),
				"actor_type":  "User",
				"bypass_mode": "pull_request",
			}},
		},
	}

	got, err := ParseBranchControls(rulesets)
	require.NoError(t, err)
	assert.Equal(t, 3, got.RequiredApprovals)
	assert.True(t, got.RequiresCodeownerReview)
	assert.True(t, got.LinearHistory)
	assert.True(t, got.DismissStaleApprovals)
	assert.True(t, got.RestrictsForcePush)
	assert.True(t, got.EvidenceComplete)
	require.Len(t, got.BypassActors, 2)
	assert.Equal(t, "Team", got.BypassActors[0].ActorType)
	assert.Equal(t, "34", got.BypassActors[0].ActorID)
	assert.Equal(t, []string{"always"}, got.BypassActors[0].BypassModes)
	assert.Equal(t, []string{"ruleset:12"}, got.BypassActors[0].BypassScopes)
	assert.Equal(t, "User", got.BypassActors[1].ActorType)
	assert.Equal(t, "56", got.BypassActors[1].ActorID)
	assert.Equal(t, []string{"pull_request"}, got.BypassActors[1].BypassModes)
	assert.Equal(t, []string{"ruleset:13"}, got.BypassActors[1].BypassScopes)
}

func TestParseBranchControlsNoApplicableRulesets(t *testing.T) {
	got, err := ParseBranchControls([]Object{})
	require.NoError(t, err)
	assert.Equal(t, 0, got.RequiredApprovals)
	assert.False(t, got.RequiresCodeownerReview)
	assert.False(t, got.LinearHistory)
	assert.False(t, got.DismissStaleApprovals)
	assert.False(t, got.RestrictsForcePush)
	assert.Empty(t, got.BypassActors)
	assert.NotNil(t, got.BypassActors)
	assert.True(t, got.EvidenceComplete)
}

func TestParseBranchControlsRejectsIncompleteEvidence(t *testing.T) {
	tests := []struct {
		name    string
		ruleset Object
	}{
		{
			name: "missing rules",
			ruleset: Object{
				"id": json.Number("1"),
			},
		},
		{
			name: "missing approval count",
			ruleset: Object{
				"rules": []any{Object{
					"type":       "pull_request",
					"parameters": Object{},
				}},
			},
		},
		{
			name: "malformed approval count",
			ruleset: Object{
				"rules": []any{Object{
					"type": "pull_request",
					"parameters": Object{
						"required_approving_review_count": "two",
					},
				}},
			},
		},
		{
			name: "malformed boolean",
			ruleset: Object{
				"rules": []any{Object{
					"type": "pull_request",
					"parameters": Object{
						"required_approving_review_count": json.Number("2"),
						"require_code_owner_review":       "true",
					},
				}},
			},
		},
		{
			name: "missing bypass mode",
			ruleset: Object{
				"id":    json.Number("1"),
				"rules": []any{},
				"bypass_actors": []any{Object{
					"actor_id":   json.Number("42"),
					"actor_type": "Team",
				}},
			},
		},
		{
			name: "missing bypass actor ID",
			ruleset: Object{
				"id":    json.Number("1"),
				"rules": []any{},
				"bypass_actors": []any{Object{
					"actor_type":  "Team",
					"bypass_mode": "always",
				}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseBranchControls([]Object{tt.ruleset})
			require.Error(t, err)
		})
	}
}
