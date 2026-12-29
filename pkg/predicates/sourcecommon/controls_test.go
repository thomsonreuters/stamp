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

package sourcecommon

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDeriveTier(t *testing.T) {
	tests := []struct {
		name     string
		controls ObservedControls
		want     string
		wantErr  error
	}{
		{
			name: "incomplete evidence",
			controls: ObservedControls{
				BypassActors:     []BypassActor{},
				EvidenceComplete: false,
			},
			wantErr: ErrIncompleteControls,
		},
		{
			name: "no approvals",
			controls: ObservedControls{
				BypassActors:     []BypassActor{},
				EvidenceComplete: true,
			},
			want: Untiered,
		},
		{
			name: "tier one controls with individual user bypass",
			controls: ObservedControls{
				RequiredApprovals:       2,
				RequiresCodeownerReview: true,
				LinearHistory:           true,
				DismissStaleApprovals:   true,
				RestrictsForcePush:      true,
				BypassActors: []BypassActor{{
					ActorType:    BypassActorUser,
					ActorID:      "17",
					BypassModes:  []string{"always"},
					BypassScopes: []string{"ruleset:3"},
				}},
				EvidenceComplete: true,
			},
			want: Tier1Protected,
		},
		{
			name: "broad bypass does not qualify for tier one",
			controls: ObservedControls{
				RequiredApprovals:       2,
				RequiresCodeownerReview: true,
				LinearHistory:           true,
				DismissStaleApprovals:   true,
				RestrictsForcePush:      true,
				BypassActors: []BypassActor{{
					ActorType:    "team",
					ActorID:      "9",
					BypassModes:  []string{"always"},
					BypassScopes: []string{"ruleset:3"},
				}},
				EvidenceComplete: true,
			},
			want: Tier2,
		},
		{
			name: "missing bypass list is incomplete",
			controls: ObservedControls{
				RequiredApprovals: 2,
				EvidenceComplete:  true,
			},
			wantErr: ErrIncompleteControls,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := DeriveTier(tt.controls)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestObservedControlsJSONOmitsInternalCompleteness(t *testing.T) {
	controls := ObservedControls{
		RequiredApprovals: 2,
		BypassActors:      []BypassActor{},
		EvidenceComplete:  true,
	}

	encoded, err := json.Marshal(controls)
	require.NoError(t, err)
	assert.NotContains(t, string(encoded), "EvidenceComplete")
	assert.Contains(t, string(encoded), `"bypassActors":[]`)
}
