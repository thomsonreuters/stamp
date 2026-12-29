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
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/attestors/githubsource"
	"github.com/thomsonreuters/stamp/pkg/clients/github"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/logger"
)

func TestAttestorCollectionFailuresProduceNoPredicateOrSubject(t *testing.T) {
	tests := []struct {
		name                string
		mutatePullRequest   func(github.Object)
		commitSHA           string
		expectDependentRead bool
		wantErr             error
	}{
		{
			name: "not merged",
			mutatePullRequest: func(pullRequest github.Object) {
				pullRequest["merged"] = false
			},
			wantErr: githubsource.ErrNotMerged,
		},
		{
			name: "missing merge commit SHA",
			mutatePullRequest: func(pullRequest github.Object) {
				delete(pullRequest, "merge_commit_sha")
			},
			wantErr: githubsource.ErrMissingField,
		},
		{
			name: "missing merged by",
			mutatePullRequest: func(pullRequest github.Object) {
				delete(pullRequest, "merged_by")
			},
			wantErr: githubsource.ErrMissingField,
		},
		{
			name: "missing merged at",
			mutatePullRequest: func(pullRequest github.Object) {
				delete(pullRequest, "merged_at")
			},
			wantErr: githubsource.ErrMissingField,
		},
		{
			name:                "inconsistent landed commit",
			commitSHA:           strings.Repeat("e", 40),
			expectDependentRead: true,
			wantErr:             githubsource.ErrInconsistentSnapshot,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := github.SetupMockRESTClient(t)
			options := githubsource.Options{Owner: "acme", Repository: "widget", PullRequest: 17}
			pullRequest := failurePullRequest()
			if tt.mutatePullRequest != nil {
				tt.mutatePullRequest(pullRequest)
			}
			repository := github.Object{
				"default_branch": "main",
				"html_url":       "https://github.com/acme/widget",
				"owner":          map[string]any{"id": int64(9)},
			}
			ctx := mock.Anything
			client.On("GetRepository", ctx, options.Owner, options.Repository).Return(repository, nil).Once()
			client.On("GetPullRequest", ctx, options.Owner, options.Repository, options.PullRequest).
				Return(pullRequest, nil).Once()
			client.On("ListPullRequestReviews", ctx, options.Owner, options.Repository, options.PullRequest).
				Return([]github.Object{}, nil).Once()
			client.On("ListIssueTimeline", ctx, options.Owner, options.Repository, options.PullRequest).
				Return([]github.Object{}, nil).Once()
			if tt.expectDependentRead {
				commitSHA := tt.commitSHA
				if commitSHA == "" {
					commitSHA = strings.Repeat("c", 40)
				}
				client.On("GetCommit", ctx, options.Owner, options.Repository, strings.Repeat("c", 40)).
					Return(github.Object{"sha": commitSHA}, nil).Once()
				client.On("ListRulesets", ctx, options.Owner, options.Repository).
					Return([]github.Object{}, nil).Once()
				client.On("ListRuleSuites", ctx, options.Owner, options.Repository, "refs/heads/main").
					Return([]github.Object(nil), &github.APIError{
						Method: http.MethodGet, Path: "/rule-suites", StatusCode: http.StatusNotFound,
					}).Once()
			}

			a := &Attestor{
				logger: logger.NewNoop(),
				client: client,
				config: Config{
					Repository:  "acme/widget",
					Owner:       options.Owner,
					Repo:        options.Repository,
					PullRequest: options.PullRequest,
					LandingKind: string(landingKindPromotion),
				},
			}
			err := a.Attest(context.Background(), nil)
			require.ErrorIs(t, err, tt.wantErr)
			require.Nil(t, a.snapshot)
			require.Empty(t, a.Subjects(nil))
			predicate, generateErr := a.GeneratePredicate(nil)
			require.ErrorIs(t, generateErr, ErrNotCollected)
			require.Nil(t, predicate)
			client.AssertExpectations(t)
		})
	}
}

func TestGeneratePredicateRejectsMissingOrMismatchedPredecessorWithoutOutput(t *testing.T) {
	tests := []struct {
		name        string
		predecessor *verifiedPredecessor
	}{
		{name: "missing predecessor"},
		{
			name: "predecessor for another branch",
			predecessor: func() *verifiedPredecessor {
				predecessor, err := loadPredecessor(writePredecessor(t,
					onboardingStatement(t, "acme/widget", "refs/heads/other")))
				require.NoError(t, err)
				return predecessor
			}(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &Attestor{
				logger:      logger.NewNoop(),
				snapshot:    landingSnapshot("Promotion (#17)", []string{strings.Repeat("d", 40)}),
				predecessor: tt.predecessor,
				config:      Config{LandingKind: string(landingKindPromotion)},
			}
			predicate, err := a.GeneratePredicate(nil)
			require.ErrorIs(t, err, ErrInvalidPredecessor)
			require.Nil(t, predicate)
			require.Empty(t, a.Subjects(nil))
		})
	}
}

func TestSubjectsRemainEmptyWhenPredicateBuildFails(t *testing.T) {
	predecessor, err := loadPredecessor(writePredecessor(t,
		onboardingStatement(t, "acme/widget", "refs/heads/main")))
	require.NoError(t, err)
	a := &Attestor{
		logger:      logger.NewNoop(),
		snapshot:    landingSnapshot("Promotion (#17)", []string{strings.Repeat("d", 40)}),
		predecessor: predecessor,
		config:      Config{LandingKind: string(landingKindPromotion)},
	}
	a.subjects = []intoto.Subject{{Name: "stale-subject", Digest: map[string]string{"gitCommit": "x"}}}
	_, err = a.GeneratePredicate(nil)
	require.ErrorIs(t, err, ErrInvalidPredecessor)
	require.Empty(t, a.Subjects(nil))
}

func failurePullRequest() github.Object {
	return github.Object{
		"merged":           true,
		"number":           int64(17),
		"merge_commit_sha": strings.Repeat("c", 40),
		"html_url":         "https://github.com/acme/widget/pull/17",
		"merged_at":        "2026-12-01T10:10:00Z",
		"merged_by":        map[string]any{"login": "carol"},
		"head":             map[string]any{"sha": strings.Repeat("b", 40)},
		"base":             map[string]any{"ref": "main"},
	}
}
