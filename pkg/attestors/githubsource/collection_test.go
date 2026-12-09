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

package githubsource

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/clients/github"
	"github.com/thomsonreuters/stamp/pkg/logger"
)

func TestCollectBuildsMergePinnedSnapshot(t *testing.T) {
	client := github.SetupMockRESTClient(t)
	options := testOptions()
	repository := github.Object{
		"default_branch": "main",
		"owner":          map[string]any{"id": int64(9)},
	}
	pullRequest := testPullRequest()
	reviews := []github.Object{
		testReview(1, 21, "APPROVED", "2026-12-01T10:00:00Z"),
		testReview(2, 21, "CHANGES_REQUESTED", "2026-12-01T10:01:00Z"),
		testReview(3, 22, "APPROVED", "2026-12-01T10:02:00Z"),
	}
	commit := github.Object{"sha": "cccccccccccccccccccccccccccccccccccccccc"}

	expectCollection(client, options, repository, pullRequest, reviews, commit, nil,
		&github.APIError{Method: http.MethodGet, Path: "/rule-suites", StatusCode: http.StatusNotFound})

	snapshot, err := Collect(context.Background(), client, options)
	require.NoError(t, err)
	assert.Equal(t, "main", snapshot.BaseRef)
	assert.Equal(t, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", snapshot.HeadSHA)
	assert.Equal(t, "cccccccccccccccccccccccccccccccccccccccc", snapshot.LandedSHA)
	assert.Equal(t, 1, snapshot.ActualApprovals)
	assert.Equal(t, 0, snapshot.ObservedRequiredApprovals)
	assert.True(t, snapshot.ObservedControls.EvidenceComplete)
	assert.Empty(t, snapshot.ObservedControls.BypassActors)
	assert.Equal(t, http.StatusNotFound, snapshot.RuleSuitesStatus)
	assert.Equal(t, options.Now().UTC(), snapshot.CollectedAt)
	client.AssertExpectations(t)
}

func TestCountApprovalsUsesLatestReviewPerReviewer(t *testing.T) {
	reviews := []github.Object{
		testReview(4, 33, "APPROVED", "2026-12-01T10:03:00Z"),
		testReview(2, 22, "APPROVED", "2026-12-01T10:01:00Z"),
		testReview(1, 22, "CHANGES_REQUESTED", "2026-12-01T10:00:00Z"),
		testReview(3, 33, "COMMENTED", "2026-12-01T10:02:00Z"),
	}

	count, err := CountApprovals(reviews)
	require.NoError(t, err)
	assert.Equal(t, 2, count)

	reviews = append(reviews, testReview(5, 33, "DISMISSED", "2026-12-01T10:04:00Z"))
	count, err = CountApprovals(reviews)
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

func TestCollectRejectsInconsistentLandedCommit(t *testing.T) {
	client := github.SetupMockRESTClient(t)
	options := testOptions()
	repository := github.Object{
		"default_branch": "main",
		"owner":          map[string]any{"id": int64(9)},
	}
	pullRequest := testPullRequest()
	commit := github.Object{"sha": "dddddddddddddddddddddddddddddddddddddddd"}
	expectCollection(client, options, repository, pullRequest, []github.Object{}, commit, nil,
		&github.APIError{Method: http.MethodGet, Path: "/rule-suites", StatusCode: http.StatusNotFound})

	_, err := Collect(context.Background(), client, options)
	require.ErrorIs(t, err, ErrInconsistentSnapshot)
	assert.Contains(t, err.Error(), "pull_request.merge_commit_sha")
	client.AssertExpectations(t)
}

func testOptions() Options {
	return Options{
		Owner:       "acme",
		Repository:  "widget",
		PullRequest: 17,
		Now: func() time.Time {
			return time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
		},
		Logger: logger.NewNoop(),
	}
}

func testPullRequest() github.Object {
	return github.Object{
		"merged":           true,
		"number":           int64(17),
		"merge_commit_sha": "cccccccccccccccccccccccccccccccccccccccc",
		"html_url":         "https://github.com/acme/widget/pull/17",
		"merged_at":        "2026-12-01T10:10:00Z",
		"merged_by":        map[string]any{"login": "carol"},
		"head":             map[string]any{"sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
		"base":             map[string]any{"ref": "main"},
	}
}

func testReview(id, reviewerID int64, state, submittedAt string) github.Object {
	return github.Object{
		"id":           id,
		"state":        state,
		"submitted_at": submittedAt,
		"user":         map[string]any{"id": reviewerID},
	}
}

func expectCollection(
	client *github.MockRESTClient,
	options Options,
	repository, pullRequest github.Object,
	reviews []github.Object,
	commit github.Object,
	rulesets []github.Object,
	ruleSuitesErr error,
) {
	ctx := mock.Anything
	client.On("GetRepository", ctx, options.Owner, options.Repository).Return(repository, nil).Once()
	client.On("GetPullRequest", ctx, options.Owner, options.Repository, options.PullRequest).Return(pullRequest, nil).Once()
	client.On("ListPullRequestReviews", ctx, options.Owner, options.Repository, options.PullRequest).Return(reviews, nil).Once()
	client.On("ListIssueTimeline", ctx, options.Owner, options.Repository, options.PullRequest).Return([]github.Object{}, nil).Once()
	client.On("GetCommit", ctx, options.Owner, options.Repository, "cccccccccccccccccccccccccccccccccccccccc").Return(commit, nil).Once()
	client.On("ListRulesets", ctx, options.Owner, options.Repository).Return(rulesets, nil).Once()
	client.On("ListRuleSuites", ctx, options.Owner, options.Repository, "refs/heads/main").
		Return([]github.Object(nil), ruleSuitesErr).Once()
}
