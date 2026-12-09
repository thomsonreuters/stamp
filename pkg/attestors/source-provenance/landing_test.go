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

package sourceprovenance

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/attestors/githubsource"
	"github.com/thomsonreuters/stamp/pkg/clients/github"
	prpredicate "github.com/thomsonreuters/stamp/pkg/predicates/pr-review/v1"
	sourcepredicate "github.com/thomsonreuters/stamp/pkg/predicates/source-provenance/v1"
)

func TestLandingStrategiesFromFixtures(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "landing_methods.json"))
	require.NoError(t, err)
	var fixtures []struct {
		Name              string   `json:"name"`
		LandingKind       string   `json:"landingKind"`
		HeadSHA           string   `json:"headSHA"`
		LandedSHA         string   `json:"landedSHA"`
		PullRequestNumber int64    `json:"pullRequestNumber"`
		Parents           []string `json:"parents"`
		CommitMessage     string   `json:"commitMessage"`
		ExpectedStrategy  string   `json:"expectedStrategy"`
		ExpectedError     string   `json:"expectedError"`
	}
	require.NoError(t, json.Unmarshal(data, &fixtures))
	require.Len(t, fixtures, 3)

	for _, fixture := range fixtures {
		t.Run(fixture.Name, func(t *testing.T) {
			snapshot := landingSnapshot(fixture.CommitMessage, fixture.Parents)
			snapshot.HeadSHA = fixture.HeadSHA
			snapshot.LandedSHA = fixture.LandedSHA
			snapshot.PullRequestNumber = fixture.PullRequestNumber
			snapshot.PullRequest["number"] = fixture.PullRequestNumber
			head, ok := snapshot.PullRequest["head"].(map[string]any)
			require.True(t, ok)
			head["sha"] = fixture.HeadSHA
			snapshot.Commit["sha"] = fixture.LandedSHA

			sharedStrategy := prpredicate.LandingMethod(
				len(fixture.Parents),
				fixture.LandedSHA,
				fixture.HeadSHA,
				fixture.PullRequestNumber,
				func() string { return fixture.CommitMessage },
			)
			assert.Equal(t, fixture.ExpectedStrategy, sharedStrategy)

			strategy, _, err := deriveLanding(snapshot, landingKind(fixture.LandingKind))
			if fixture.ExpectedError == "identity-landing" {
				require.ErrorIs(t, err, ErrIdentityLanding)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, fixture.ExpectedStrategy, strategy)
			assert.Equal(t, sharedStrategy, strategy)
		})
	}
}

func TestDeriveLanding_ParentShapes(t *testing.T) {
	t.Run("promotion contains only reviewed head", func(t *testing.T) {
		snapshot := landingSnapshot(
			"Change (#17)",
			[]string{strings.Repeat("d", 40)},
		)
		strategy, edges, err := deriveLanding(snapshot, landingKindPromotion)
		require.NoError(t, err)
		assert.Equal(t, sourcepredicate.MergeStrategySquash, strategy)
		require.Len(t, edges, 1)
		assert.Equal(t, "git+https://github.com/acme/feature@refs/heads/topic/change", edges[0].URI)
		assert.Equal(t, map[string]string{"gitCommit": snapshot.HeadSHA}, edges[0].Digest)
		assert.Nil(t, edges[0].Annotations)
	})

	t.Run("merge integration uses authenticated commit parents", func(t *testing.T) {
		baseParent := strings.Repeat("d", 40)
		snapshot := landingSnapshot("", []string{baseParent, strings.Repeat("b", 40)})
		snapshot.RuleSuites = []github.Object{passingSuite(snapshot, baseParent)}
		snapshot.RuleSuitesStatus = 0

		strategy, edges, err := deriveLanding(snapshot, landingKindIntegration)
		require.NoError(t, err)
		assert.Equal(t, sourcepredicate.MergeStrategyMerge, strategy)
		require.Len(t, edges, 2)
		assert.Equal(t, map[string]string{"gitCommit": snapshot.HeadSHA}, edges[0].Digest)
		assert.Equal(t, map[string]string{"gitCommit": baseParent}, edges[1].Digest)
		assert.Equal(t, sourcepredicate.ParentRoleContinuityParent,
			edges[1].Annotations[sourcepredicate.ParentRoleAnnotation])
	})

	t.Run("squash integration uses first landed parent", func(t *testing.T) {
		baseParent := strings.Repeat("d", 40)
		snapshot := landingSnapshot("Change (#17)", []string{baseParent})
		snapshot.RuleSuites = []github.Object{passingSuite(snapshot, baseParent)}
		snapshot.RuleSuitesStatus = 0

		strategy, edges, err := deriveLanding(snapshot, landingKindIntegration)
		require.NoError(t, err)
		assert.Equal(t, sourcepredicate.MergeStrategySquash, strategy)
		require.Len(t, edges, 2)
		assert.Equal(t, map[string]string{"gitCommit": baseParent}, edges[1].Digest)
	})

	t.Run("identity rebase fails closed", func(t *testing.T) {
		snapshot := landingSnapshot("", []string{strings.Repeat("d", 40)})
		snapshot.HeadSHA = snapshot.LandedSHA
		snapshot.PullRequest["commits"] = int64(1)

		_, _, err := deriveLanding(snapshot, landingKindIntegration)
		require.ErrorIs(t, err, ErrIdentityLanding)
	})
}

func TestDeriveLanding_RejectsInvalidEdges(t *testing.T) {
	t.Run("missing landing kind", func(t *testing.T) {
		_, _, err := deriveLanding(landingSnapshot("Change (#17)", []string{strings.Repeat("d", 40)}), "")
		require.ErrorIs(t, err, ErrInvalidLanding)
	})

	t.Run("merge parent mismatch", func(t *testing.T) {
		snapshot := landingSnapshot("", []string{strings.Repeat("d", 40), strings.Repeat("e", 40)})
		_, _, err := deriveLanding(snapshot, landingKindIntegration)
		require.ErrorIs(t, err, ErrInvalidLanding)
		assert.Contains(t, err.Error(), "second parent")
	})

	t.Run("multi-commit rebase integration unsupported", func(t *testing.T) {
		snapshot := landingSnapshot("", []string{strings.Repeat("d", 40)})
		snapshot.PullRequest["commits"] = int64(2)
		_, err := deriveParentEdges(snapshot, landingKindIntegration, sourcepredicate.MergeStrategyRebase,
			[]string{strings.Repeat("d", 40)})
		require.ErrorIs(t, err, ErrUnsupportedRebase)
	})

	t.Run("unknown merge strategy", func(t *testing.T) {
		snapshot := landingSnapshot("Change without pull request reference", []string{strings.Repeat("d", 40)})
		_, _, err := deriveLanding(snapshot, landingKindPromotion)
		require.ErrorIs(t, err, ErrInvalidLanding)
	})
}

func TestDeriveLanding_ValidatesRuleSuiteConsistency(t *testing.T) {
	t.Run("before sha mismatch", func(t *testing.T) {
		snapshot := landingSnapshot("", []string{strings.Repeat("d", 40), strings.Repeat("b", 40)})
		snapshot.RuleSuitesStatus = 0
		snapshot.RuleSuites = []github.Object{passingSuite(snapshot, strings.Repeat("e", 40))}

		_, _, err := deriveLanding(snapshot, landingKindIntegration)
		require.ErrorIs(t, err, githubsource.ErrInconsistentSnapshot)
		assert.Contains(t, err.Error(), "before_sha")
	})

	t.Run("no passing suite", func(t *testing.T) {
		baseParent := strings.Repeat("d", 40)
		snapshot := landingSnapshot("", []string{baseParent, strings.Repeat("b", 40)})
		suite := passingSuite(snapshot, baseParent)
		suite["evaluation_result"] = "fail"
		snapshot.RuleSuitesStatus = 0
		snapshot.RuleSuites = []github.Object{suite}

		_, _, err := deriveLanding(snapshot, landingKindIntegration)
		require.ErrorIs(t, err, githubsource.ErrInconsistentSnapshot)
		assert.Contains(t, err.Error(), "no passing rule suite")
	})

	t.Run("unavailable suites are explicitly non-blocking", func(t *testing.T) {
		snapshot := landingSnapshot("", []string{strings.Repeat("d", 40), strings.Repeat("b", 40)})
		snapshot.RuleSuitesStatus = 404
		_, _, err := deriveLanding(snapshot, landingKindIntegration)
		require.NoError(t, err)
	})
}

func TestDeriveLanding_ReviewedDigestComesFromHeadSHA(t *testing.T) {
	snapshot := landingSnapshot("", []string{strings.Repeat("d", 40), strings.Repeat("b", 40)})
	snapshot.PullRequest["title"] = "PR title with " + strings.Repeat("e", 40)
	snapshot.PullRequest["body"] = "PR body with " + strings.Repeat("f", 40)

	_, edges, err := deriveLanding(snapshot, landingKindIntegration)
	require.NoError(t, err)
	require.Len(t, edges, 2)
	assert.Equal(t, map[string]string{"gitCommit": snapshot.HeadSHA}, edges[0].Digest)
	assert.NotContains(t, edges[0].Digest["gitCommit"], strings.Repeat("e", 40))
}

func TestDeriveLanding_LazyCommitMessageRead(t *testing.T) {
	snapshot := landingSnapshot("", []string{strings.Repeat("d", 40), strings.Repeat("b", 40)})
	delete(snapshot.Commit, "commit")
	_, _, err := deriveLanding(snapshot, landingKindPromotion)
	require.NoError(t, err)
}

func landingSnapshot(message string, parents []string) *githubsource.Snapshot {
	parentObjects := make([]any, 0, len(parents))
	for _, sha := range parents {
		parentObjects = append(parentObjects, map[string]any{"sha": sha})
	}
	commit := github.Object{
		"sha":     strings.Repeat("c", 40),
		"parents": parentObjects,
	}
	if message != "" {
		commit["commit"] = map[string]any{"message": message}
	}
	return &githubsource.Snapshot{
		Owner:          "acme",
		RepositoryName: "acme/widget",
		Repository:     github.Object{"html_url": "https://github.com/acme/widget"},
		PullRequest: github.Object{
			"number":  int64(17),
			"commits": int64(1),
			"head": map[string]any{
				"sha": strings.Repeat("b", 40),
				"ref": "topic/change",
				"repo": map[string]any{
					"html_url": "https://github.com/acme/feature",
				},
			},
			"base": map[string]any{"ref": "dev"},
		},
		Commit:            commit,
		BaseRef:           "dev",
		HeadSHA:           strings.Repeat("b", 40),
		LandedSHA:         strings.Repeat("c", 40),
		PullRequestNumber: 17,
		RuleSuitesStatus:  404,
	}
}

func passingSuite(snapshot *githubsource.Snapshot, beforeSHA string) github.Object {
	return github.Object{
		"ref":               "refs/heads/" + snapshot.BaseRef,
		"before_sha":        beforeSHA,
		"after_sha":         snapshot.LandedSHA,
		"result":            "pass",
		"evaluation_result": "pass",
	}
}
