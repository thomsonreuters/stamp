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
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/attestors/githubsource"
	"github.com/thomsonreuters/stamp/pkg/clients/github"
	"github.com/thomsonreuters/stamp/pkg/core"
	"github.com/thomsonreuters/stamp/pkg/logger"
	onboarding "github.com/thomsonreuters/stamp/pkg/predicates/source-onboarding/v1"
	sourcepredicate "github.com/thomsonreuters/stamp/pkg/predicates/source-provenance/v1"
	"github.com/thomsonreuters/stamp/pkg/predicates/sourcecommon"
)

func TestMetadataAndRegistered(t *testing.T) {
	a := &Attestor{logger: logger.NewNoop()}
	assert.Equal(t, id, a.ID())
	assert.Equal(t, sourcepredicate.PredicateURI, a.PredicateURI())
	assert.Equal(t, name, a.Name())
	assert.NotEmpty(t, a.Description())
	assert.Equal(t, "Source Provenance v1", a.Schema().Title)

	registered, err := core.GetAttestorByID(id, logger.NewNoop())
	require.NoError(t, err)
	assert.Equal(t, id, registered.ID())
}

func TestValidateConfig(t *testing.T) {
	valid := core.Config{
		configRepository:           "acme/widget",
		configPullRequest:          17,
		configPredecessorStatement: "./predecessor.json",
		configLandingKind:          string(landingKindIntegration),
	}
	tests := []struct {
		name    string
		config  core.Config
		wantErr string
	}{
		{name: "valid", config: valid},
		{name: "missing repository", config: core.Config{
			configPullRequest:          17,
			configPredecessorStatement: "./predecessor.json",
			configLandingKind:          string(landingKindIntegration),
		}, wantErr: configRepository},
		{name: "missing predecessor", config: core.Config{
			configRepository:  "acme/widget",
			configPullRequest: 17,
			configLandingKind: string(landingKindIntegration),
		}, wantErr: configPredecessorStatement},
		{name: "empty predecessor", config: core.Config{
			configRepository:           "acme/widget",
			configPullRequest:          17,
			configPredecessorStatement: " ",
			configLandingKind:          string(landingKindIntegration),
		}, wantErr: configPredecessorStatement},
		{name: "missing landing kind", config: core.Config{
			configRepository:           "acme/widget",
			configPullRequest:          17,
			configPredecessorStatement: "./predecessor.json",
		}, wantErr: configLandingKind},
		{name: "unknown landing kind", config: core.Config{
			configRepository:           "acme/widget",
			configPullRequest:          17,
			configPredecessorStatement: "./predecessor.json",
			configLandingKind:          "unknown",
		}, wantErr: configLandingKind},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &Attestor{logger: logger.NewNoop()}
			err := a.ValidateConfig(tt.config)
			if tt.wantErr == "" {
				require.NoError(t, err)
				assert.Equal(t, github.DefaultAPIURL, a.config.APIURL)
				assert.Equal(t, defaultTokenEnv, a.config.TokenEnv)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestParseConfig(t *testing.T) {
	a := &Attestor{logger: logger.NewNoop()}
	a.parseConfig(core.Config{
		configRepository:           " acme/widget ",
		configPullRequest:          17,
		configPredecessorStatement: " ./prior.json ",
		configLandingKind:          " integration ",
	})
	assert.Equal(t, Config{
		Repository:           "acme/widget",
		Owner:                "acme",
		Repo:                 "widget",
		PullRequest:          17,
		APIURL:               github.DefaultAPIURL,
		TokenEnv:             defaultTokenEnv,
		PredecessorStatement: "./prior.json",
		LandingKind:          string(landingKindIntegration),
	}, a.config)
}

func TestGeneratePredicateBeforeAttest(t *testing.T) {
	a := &Attestor{logger: logger.NewNoop()}
	predicate, err := a.GeneratePredicate(nil)
	require.ErrorIs(t, err, ErrNotCollected)
	assert.Nil(t, predicate)
	assert.Empty(t, a.Subjects(nil))
}

func TestLoadPredecessorAcceptsTypedStatements(t *testing.T) {
	t.Run("source-onboarding", func(t *testing.T) {
		path := writePredecessor(t, onboardingStatement(t, "acme/widget", "refs/heads/main"))
		predecessor, err := loadPredecessor(path)
		require.NoError(t, err)
		assert.Equal(t, onboarding.PredicateURI, predecessor.predicateType)
		assert.Equal(t, "acme/widget", predecessor.repository)
		assert.Equal(t, "refs/heads/main", predecessor.branch)
		assert.Equal(t, sourcecommon.ControlTierTier2, predecessor.claimedTier)
		assert.Equal(t, 2, predecessor.claimedRequiredApprovals)
		require.NoError(t, validatePredecessorForSnapshot(predecessor, predecessorSnapshot()))
	})

	t.Run("source-provenance", func(t *testing.T) {
		path := writePredecessor(t, provenanceStatement(t, "https://github.com/acme/widget", "refs/heads/main"))
		predecessor, err := loadPredecessor(path)
		require.NoError(t, err)
		assert.Equal(t, sourcepredicate.PredicateURI, predecessor.predicateType)
		assert.Equal(t, "https://github.com/acme/widget", predecessor.repository)
		assert.Equal(t, "refs/heads/main", predecessor.branch)
		assert.Equal(t, sourcecommon.ControlTierTier2, predecessor.claimedTier)
		assert.Equal(t, 2, predecessor.claimedRequiredApprovals)
		require.NoError(t, validatePredecessorForSnapshot(predecessor, predecessorSnapshot()))
	})
}

func TestLoadPredecessorRejectsMalformedOrUnsupportedStatements(t *testing.T) {
	valid := onboardingStatement(t, "acme/widget", "refs/heads/main")
	tests := []struct {
		name string
		data []byte
	}{
		{name: "wrong statement type", data: replaceJSONField(t, valid, "_type", "wrong")},
		{name: "unsupported predicate type", data: replaceJSONField(t, valid, "predicateType", "https://example.com/unknown/v1")},
		{name: "missing required claim", data: removePredicateField(t, valid, "requiredApprovals")},
		{name: "missing provenance claim", data: removePredicateField(
			t, provenanceStatement(t, "https://github.com/acme/widget", "refs/heads/main"),
			"claimedRequiredApprovals",
		)},
		{name: "multiple subjects", data: replaceSubjectCount(t, valid)},
		{name: "trailing JSON value", data: append(append([]byte(nil), valid...), []byte(` {}`)...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			predecessor, err := loadPredecessor(writePredecessor(t, tt.data))
			require.ErrorIs(t, err, ErrInvalidPredecessor)
			require.Nil(t, predecessor)
		})
	}

	t.Run("missing file", func(t *testing.T) {
		predecessor, err := loadPredecessor(filepath.Join(t.TempDir(), "missing.json"))
		require.ErrorIs(t, err, ErrInvalidPredecessor)
		assert.Contains(t, err.Error(), "reading statement file")
		require.Nil(t, predecessor)
	})
}

func TestValidatePredecessorForSnapshotRejectsWrongRepositoryOrBranch(t *testing.T) {
	snapshot := predecessorSnapshot()
	for _, tt := range []struct {
		name       string
		repository string
		branch     string
	}{
		{name: "wrong repository", repository: "acme/other", branch: "refs/heads/main"},
		{name: "wrong branch", repository: "acme/widget", branch: "refs/heads/dev"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			predecessor, err := loadPredecessor(writePredecessor(t, onboardingStatement(t, tt.repository, tt.branch)))
			require.NoError(t, err)
			err = validatePredecessorForSnapshot(predecessor, snapshot)
			require.ErrorIs(t, err, ErrInvalidPredecessor)
		})
	}
}

func TestAttestorBuildsPredicateFromSnapshotAndPredecessor(t *testing.T) {
	client := github.SetupMockRESTClient(t)
	snapshotOptions := githubsource.Options{Owner: "acme", Repository: "widget", PullRequest: 17}
	repository := github.Object{
		"default_branch": "main",
		"html_url":       "https://github.com/acme/widget",
		"owner":          map[string]any{"id": int64(9)},
	}
	pullRequest := github.Object{
		"merged":           true,
		"number":           int64(17),
		"merge_commit_sha": strings.Repeat("c", 40),
		"html_url":         "https://github.com/acme/widget/pull/17",
		"merged_at":        "2026-12-01T10:10:00Z",
		"merged_by":        map[string]any{"login": "carol"},
		"title":            "Promotion (#17)",
		"head": map[string]any{
			"sha":  strings.Repeat("b", 40),
			"ref":  "topic/change",
			"repo": map[string]any{"html_url": "https://github.com/acme/feature"},
		},
		"base":    map[string]any{"ref": "main"},
		"commits": int64(1),
	}
	commit := github.Object{
		"sha":     strings.Repeat("c", 40),
		"parents": []any{map[string]any{"sha": strings.Repeat("d", 40)}},
		"commit":  map[string]any{"message": "Promotion (#17)"},
	}
	ctx := mock.Anything
	client.On("GetRepository", ctx, snapshotOptions.Owner, snapshotOptions.Repository).Return(repository, nil).Once()
	client.On("GetPullRequest", ctx, snapshotOptions.Owner, snapshotOptions.Repository, snapshotOptions.PullRequest).
		Return(pullRequest, nil).Once()
	client.On("ListPullRequestReviews", ctx, snapshotOptions.Owner, snapshotOptions.Repository, snapshotOptions.PullRequest).
		Return([]github.Object{
			{"id": int64(1), "state": "APPROVED", "submitted_at": "2026-12-01T10:00:00Z",
				"user": map[string]any{"id": int64(21)}},
			{"id": int64(2), "state": "APPROVED", "submitted_at": "2026-12-01T10:01:00Z",
				"user": map[string]any{"id": int64(22)}},
		}, nil).Once()
	client.On("ListIssueTimeline", ctx, snapshotOptions.Owner, snapshotOptions.Repository, snapshotOptions.PullRequest).
		Return([]github.Object{}, nil).Once()
	client.On("GetCommit", ctx, snapshotOptions.Owner, snapshotOptions.Repository, strings.Repeat("c", 40)).
		Return(commit, nil).Once()
	client.On("ListRulesets", ctx, snapshotOptions.Owner, snapshotOptions.Repository).
		Return([]github.Object{{"id": int64(7)}}, nil).Once()
	client.On("GetRuleset", ctx, snapshotOptions.Owner, snapshotOptions.Repository, int64(7)).
		Return(github.Object{
			"id":          int64(7),
			"target":      "branch",
			"enforcement": "active",
			"conditions": map[string]any{"ref_name": map[string]any{
				"include": []any{"refs/heads/main"},
				"exclude": []any{},
			}},
			"rules": []any{map[string]any{
				"type": "pull_request",
				"parameters": map[string]any{
					"required_approving_review_count": int64(2),
				},
			}},
		}, nil).Once()
	client.On("ListRuleSuites", ctx, snapshotOptions.Owner, snapshotOptions.Repository, "refs/heads/main").
		Return([]github.Object(nil), &github.APIError{Method: http.MethodGet, Path: "/rule-suites", StatusCode: http.StatusNotFound}).Once()

	predecessor, err := loadPredecessor(writePredecessor(t,
		onboardingStatementWithApprovals(t, "acme/widget", "refs/heads/main", 3)))
	require.NoError(t, err)
	a := &Attestor{
		logger:      logger.NewNoop(),
		client:      client,
		predecessor: predecessor,
		config: Config{
			Owner:       snapshotOptions.Owner,
			Repo:        snapshotOptions.Repository,
			PullRequest: snapshotOptions.PullRequest,
			LandingKind: string(landingKindPromotion),
		},
	}
	require.NoError(t, a.Attest(context.Background(), nil))
	value, err := a.GeneratePredicate(nil)
	require.NoError(t, err)
	predicate, ok := value.(sourcepredicate.Predicate)
	require.True(t, ok)
	require.NoError(t, predicate.Validate())
	assert.Equal(t, sourcepredicate.MergeStrategySquash, predicate.MergeStrategy)
	assert.Equal(t, "refs/heads/main", predicate.MergedRevision.Ref)
	assert.Equal(t, strings.Repeat("c", 40), predicate.MergedRevision.Digest["gitCommit"])
	assert.Equal(t, sourcecommon.ControlTierTier2, predicate.ClaimedTier)
	assert.Equal(t, 3, predicate.ClaimedRequiredApprovals)
	assert.Equal(t, 2, predicate.ObservedRequiredApprovals)
	assert.Equal(t, 2, predicate.ObservedControls.RequiredApprovals)
	assert.Equal(t, 2, predicate.ActualApprovals)
	require.Len(t, predicate.ReviewedParentRevisions, 1)
	assert.Equal(t, map[string]string{"gitCommit": strings.Repeat("b", 40)},
		predicate.ReviewedParentRevisions[0].Digest)
	require.Len(t, a.Subjects(nil), 1)
	assert.Equal(t, "https://github.com/acme/widget@refs/heads/main", a.Subjects(nil)[0].Name)
	assert.Equal(t, predicate.MergedRevision.Digest, a.Subjects(nil)[0].Digest)
	client.AssertNumberOfCalls(t, "GetCommit", 1)
	client.AssertExpectations(t)
}

func onboardingStatement(t *testing.T, repository, branch string) []byte {
	t.Helper()
	return onboardingStatementWithApprovals(t, repository, branch, 2)
}

func onboardingStatementWithApprovals(t *testing.T, repository, branch string, requiredApprovals int) []byte {
	t.Helper()
	predicate := onboarding.Predicate{
		Repository:        repository,
		Branch:            branch,
		OnboardingTime:    time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		RequiredApprovals: requiredApprovals,
		BypassActors:      []onboarding.BypassActor{},
		Tier:              onboarding.Tier2,
		Continuity:        onboarding.ContinuityFromThisRevisionForward,
	}
	statement, err := onboarding.BuildStatement(predicate, strings.Repeat("a", 40))
	require.NoError(t, err)
	data, err := json.Marshal(statement)
	require.NoError(t, err)
	return data
}

func provenanceStatement(t *testing.T, repository, branch string) []byte {
	t.Helper()
	predicate := sourcepredicate.Predicate{
		MergedRevision: sourcepredicate.MergedRevision{
			Ref:    branch,
			Digest: map[string]string{"gitCommit": strings.Repeat("a", 40)},
		},
		MergeStrategy: sourcepredicate.MergeStrategySquash,
		ReviewedParentRevisions: []sourcepredicate.ParentRevision{{
			URI:    "git+" + repository + "@refs/heads/feature",
			Digest: map[string]string{"gitCommit": strings.Repeat("b", 40)},
		}},
		PullRequest:               repository + "/pull/1",
		MergedBy:                  "carol",
		MergedAt:                  "2026-12-01T10:10:00Z",
		ActualApprovals:           2,
		ClaimedTier:               sourcecommon.ControlTierTier2,
		ClaimedRequiredApprovals:  2,
		ObservedRequiredApprovals: 2,
		ObservedControls: sourcecommon.ObservedControls{
			RequiredApprovals: 2,
			BypassActors:      []sourcecommon.BypassActor{},
		},
	}
	statement, err := sourcepredicate.BuildStatement(predicate, repository)
	require.NoError(t, err)
	data, err := json.Marshal(statement)
	require.NoError(t, err)
	return data
}

func predecessorSnapshot() *githubsource.Snapshot {
	return &githubsource.Snapshot{
		Owner:          "acme",
		RepositoryName: "acme/widget",
		Repository:     github.Object{"html_url": "https://github.com/acme/widget"},
		BaseRef:        "main",
	}
}

func writePredecessor(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "predecessor.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))
	return path
}

func replaceJSONField(t *testing.T, input []byte, key string, value any) []byte {
	t.Helper()
	var statement map[string]any
	require.NoError(t, json.Unmarshal(input, &statement))
	statement[key] = value
	output, err := json.Marshal(statement)
	require.NoError(t, err)
	return output
}

func removePredicateField(t *testing.T, input []byte, key string) []byte {
	t.Helper()
	var statement map[string]any
	require.NoError(t, json.Unmarshal(input, &statement))
	predicate, ok := statement["predicate"].(map[string]any)
	require.True(t, ok)
	delete(predicate, key)
	output, err := json.Marshal(statement)
	require.NoError(t, err)
	return output
}

func replaceSubjectCount(t *testing.T, input []byte) []byte {
	t.Helper()
	var statement map[string]any
	require.NoError(t, json.Unmarshal(input, &statement))
	subjects, ok := statement["subject"].([]any)
	require.True(t, ok)
	statement["subject"] = append(subjects, subjects[0])
	output, err := json.Marshal(statement)
	require.NoError(t, err)
	return output
}
