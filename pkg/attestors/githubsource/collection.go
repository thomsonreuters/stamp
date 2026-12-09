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

// Package githubsource collects the GitHub evidence shared by source
// attestations.
package githubsource

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"time"

	"github.com/thomsonreuters/stamp/pkg/clients/github"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/predicates/sourcecommon"
	"golang.org/x/sync/errgroup"
)

const (
	maxConcurrentRequests    = 4
	rulesetTargetBranch      = "branch"
	rulesetEnforcementActive = "active"
	refPatternAll            = "~ALL"
	refPatternDefaultBranch  = "~DEFAULT_BRANCH"
	refsHeadsPrefix          = "refs/heads/"
)

var (
	ErrNotMerged            = errors.New("pull request is not merged")
	ErrMissingField         = errors.New("missing required field")
	ErrInvalidField         = errors.New("invalid field")
	ErrInconsistentSnapshot = errors.New("GitHub evidence is inconsistent")
)

// Options identifies the pull request to collect. Now and Logger are optional.
type Options struct {
	Owner       string
	Repository  string
	PullRequest int
	Now         func() time.Time
	Logger      logger.Logger
}

// Snapshot contains the raw evidence and merge-pinned values derived during a
// single collection pass.
type Snapshot struct {
	CollectedAt               time.Time
	Owner                     string
	RepositoryName            string
	Repository                github.Object
	PullRequest               github.Object
	Reviews                   []github.Object
	Timeline                  []github.Object
	Commit                    github.Object
	Rulesets                  []github.Object
	RuleSuites                []github.Object
	RuleSuitesStatus          int
	PullRequestNumber         int64
	BaseRef                   string
	HeadSHA                   string
	LandedSHA                 string
	PullRequestURL            string
	MergedBy                  string
	MergedAt                  string
	DefaultBranch             string
	OrganizationID            int64
	ActualApprovals           int
	ObservedRequiredApprovals int
	ObservedControls          sourcecommon.ObservedControls
}

// Collect retrieves the GitHub responses needed by the source attestors. The
// dependent commit, ruleset, and rule-suite reads start only after the merged
// pull request identifies its landing commit and base ref.
func Collect(ctx context.Context, client github.RESTClientIface, options Options) (*Snapshot, error) {
	now := options.Now
	if now == nil {
		now = time.Now
	}
	log := options.Logger
	if log == nil {
		log = logger.NewNoop()
	}
	snapshot := &Snapshot{
		CollectedAt:    now().UTC(),
		Owner:          options.Owner,
		RepositoryName: options.Owner + "/" + options.Repository,
	}

	group, groupCtx := errgroup.WithContext(ctx)
	group.Go(func() error {
		var err error
		snapshot.Repository, err = client.GetRepository(groupCtx, options.Owner, options.Repository)
		return wrapCall(err, "get repository")
	})
	group.Go(func() error {
		var err error
		snapshot.PullRequest, err = client.GetPullRequest(groupCtx, options.Owner, options.Repository, options.PullRequest)
		return wrapCall(err, "get pull request")
	})
	group.Go(func() error {
		var err error
		snapshot.Reviews, err = client.ListPullRequestReviews(groupCtx, options.Owner, options.Repository, options.PullRequest)
		return wrapCall(err, "list reviews")
	})
	group.Go(func() error {
		var err error
		snapshot.Timeline, err = client.ListIssueTimeline(groupCtx, options.Owner, options.Repository, options.PullRequest)
		return wrapCall(err, "list timeline")
	})
	if err := group.Wait(); err != nil {
		return nil, err
	}

	reader := &responseReader{}
	if !reader.boolean(snapshot.PullRequest, "pull_request", "merged") {
		if reader.err != nil {
			return nil, reader.err
		}
		return nil, fmt.Errorf("%w: %s#%d", ErrNotMerged, snapshot.RepositoryName, options.PullRequest)
	}
	snapshot.LandedSHA = reader.string(snapshot.PullRequest, "pull_request", "merge_commit_sha")
	snapshot.PullRequestNumber = reader.integer(snapshot.PullRequest, "pull_request", "number")
	snapshot.BaseRef = reader.string(reader.object(snapshot.PullRequest, "pull_request", "base"), "pull_request.base", "ref")
	head := reader.object(snapshot.PullRequest, "pull_request", "head")
	snapshot.HeadSHA = reader.string(head, "pull_request.head", "sha")
	snapshot.PullRequestURL = reader.string(snapshot.PullRequest, "pull_request", "html_url")
	snapshot.MergedAt = reader.string(snapshot.PullRequest, "pull_request", "merged_at")
	snapshot.MergedBy = reader.string(reader.object(snapshot.PullRequest, "pull_request", "merged_by"), "pull_request.merged_by", "login")
	snapshot.DefaultBranch = reader.string(snapshot.Repository, "repository", "default_branch")
	snapshot.OrganizationID = reader.integer(reader.object(snapshot.Repository, "repository", "owner"), "repository.owner", "id")
	if reader.err != nil {
		return nil, reader.err
	}
	if snapshot.PullRequestNumber != int64(options.PullRequest) {
		return nil, fmt.Errorf("%w: requested pull request %d does not match response number %d",
			ErrInconsistentSnapshot, options.PullRequest, snapshot.PullRequestNumber)
	}

	group, groupCtx = errgroup.WithContext(ctx)
	group.Go(func() error {
		var err error
		snapshot.Commit, err = client.GetCommit(groupCtx, options.Owner, options.Repository, snapshot.LandedSHA)
		return wrapCall(err, "get landed commit")
	})
	group.Go(func() error {
		var err error
		snapshot.Rulesets, err = applicableRulesets(groupCtx, client, options.Owner, options.Repository, snapshot.BaseRef, snapshot.DefaultBranch)
		return err
	})
	group.Go(func() error {
		suites, err := client.ListRuleSuites(groupCtx, options.Owner, options.Repository, refsHeadsPrefix+snapshot.BaseRef)
		if errors.Is(err, github.ErrNotFound) {
			log.WarnContext(groupCtx, "rule suites are not readable with this token; recording evaluation as unavailable",
				"repository", options.Repository)
			snapshot.RuleSuitesStatus = http.StatusNotFound
			return nil
		}
		if err != nil {
			return wrapCall(err, "list rule suites")
		}
		snapshot.RuleSuites = make([]github.Object, 0, len(suites))
		for _, suite := range suites {
			if afterSHA, _ := suite["after_sha"].(string); afterSHA == snapshot.LandedSHA {
				snapshot.RuleSuites = append(snapshot.RuleSuites, suite)
			}
		}
		return nil
	})
	if err := group.Wait(); err != nil {
		return nil, err
	}

	commitSHA, err := requiredString(snapshot.Commit, "sha", "commit")
	if err != nil {
		return nil, err
	}
	if commitSHA != snapshot.LandedSHA {
		return nil, fmt.Errorf("%w: pull_request.merge_commit_sha %q does not match commit.sha %q",
			ErrInconsistentSnapshot, snapshot.LandedSHA, commitSHA)
	}
	controls, err := github.ParseBranchControls(snapshot.Rulesets)
	if err != nil {
		return nil, fmt.Errorf("parse branch controls: %w", err)
	}
	snapshot.ObservedControls = controls
	snapshot.ObservedRequiredApprovals = snapshot.ObservedControls.RequiredApprovals
	snapshot.ActualApprovals, err = CountApprovals(snapshot.Reviews)
	if err != nil {
		return nil, err
	}

	return snapshot, nil
}

// SortReviews orders reviews by submitted_at and then numeric ID, with absent
// timestamps first. Both pr-review serialization and approval counting use
// this order.
func SortReviews(reviews []github.Object) []github.Object {
	ordered := slices.Clone(reviews)
	slices.SortStableFunc(ordered, func(left, right github.Object) int {
		leftTime, _ := left["submitted_at"].(string)
		rightTime, _ := right["submitted_at"].(string)
		leftID, _ := integer(left["id"])
		rightID, _ := integer(right["id"])
		return cmp.Or(cmp.Compare(leftTime, rightTime), cmp.Compare(leftID, rightID))
	})
	return ordered
}

// CountApprovals counts the latest review state for each distinct GitHub user.
// Reviews with a latest state other than APPROVED do not contribute.
func CountApprovals(reviews []github.Object) (int, error) {
	for i, review := range reviews {
		source := fmt.Sprintf("reviews[%d]", i)
		if _, err := requiredInteger(review, "id", source); err != nil {
			return 0, err
		}
		if submittedAt, exists := review["submitted_at"]; exists && submittedAt != nil {
			if _, ok := submittedAt.(string); !ok {
				return 0, fmt.Errorf("%w: %s.submitted_at must be a string, got %T",
					ErrInvalidField, source, submittedAt)
			}
		}
	}
	latestState := make(map[int64]string)
	for i, review := range SortReviews(reviews) {
		source := fmt.Sprintf("reviews[%d]", i)
		reviewer, err := requiredObject(review, "user", source)
		if err != nil {
			return 0, err
		}
		reviewerID, err := requiredInteger(reviewer, "id", source+".user")
		if err != nil {
			return 0, err
		}
		state, err := requiredString(review, "state", source)
		if err != nil {
			return 0, err
		}
		latestState[reviewerID] = state
	}
	approvals := 0
	for _, state := range latestState {
		if state == "APPROVED" {
			approvals++
		}
	}
	return approvals, nil
}

func applicableRulesets(
	ctx context.Context,
	client github.RESTClientIface,
	owner, repo, baseRef, defaultBranch string,
) ([]github.Object, error) {
	summaries, err := client.ListRulesets(ctx, owner, repo)
	if err != nil {
		return nil, wrapCall(err, "list rulesets")
	}
	ids := make([]int64, 0, len(summaries))
	for i, summary := range summaries {
		id, err := requiredInteger(summary, "id", fmt.Sprintf("rulesets[%d]", i))
		if err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}

	full := make([]github.Object, len(ids))
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(maxConcurrentRequests)
	for i, id := range ids {
		group.Go(func() error {
			var err error
			full[i], err = client.GetRuleset(groupCtx, owner, repo, id)
			return wrapCall(err, fmt.Sprintf("get ruleset %d", id))
		})
	}
	if err := group.Wait(); err != nil {
		return nil, err
	}

	applicable := make([]github.Object, 0, len(full))
	for i, ruleset := range full {
		applies, err := RulesetApplies(ruleset, fmt.Sprintf("ruleset[%d]", ids[i]), baseRef, defaultBranch)
		if err != nil {
			return nil, err
		}
		if applies {
			applicable = append(applicable, ruleset)
		}
	}
	slices.SortStableFunc(applicable, func(left, right github.Object) int {
		leftID, _ := integer(left["id"])
		rightID, _ := integer(right["id"])
		return cmp.Compare(leftID, rightID)
	})
	return applicable, nil
}

// RulesetApplies reports whether a full ruleset applies to baseRef.
func RulesetApplies(ruleset github.Object, source, baseRef, defaultBranch string) (bool, error) {
	target, err := requiredString(ruleset, "target", source)
	if err != nil {
		return false, err
	}
	enforcement, err := requiredString(ruleset, "enforcement", source)
	if err != nil {
		return false, err
	}
	if target != rulesetTargetBranch || enforcement != rulesetEnforcementActive {
		return false, nil
	}

	conditions, err := optionalObject(ruleset, "conditions", source)
	if err != nil {
		return false, err
	}
	refName, err := optionalObject(conditions, "ref_name", source+".conditions")
	if err != nil {
		return false, err
	}
	include, err := optionalStringList(refName, "include", source+".conditions.ref_name")
	if err != nil {
		return false, err
	}
	exclude, err := optionalStringList(refName, "exclude", source+".conditions.ref_name")
	if err != nil {
		return false, err
	}

	matches := func(pattern string) bool { return RefPatternMatches(pattern, baseRef, defaultBranch) }
	return slices.ContainsFunc(include, matches) && !slices.ContainsFunc(exclude, matches), nil
}

// RefPatternMatches implements exact GitHub ruleset ref matching; glob patterns
// are intentionally not interpreted.
func RefPatternMatches(pattern, baseRef, defaultBranch string) bool {
	return pattern == refPatternAll ||
		(pattern == refPatternDefaultBranch && baseRef == defaultBranch) ||
		pattern == refsHeadsPrefix+baseRef ||
		pattern == baseRef
}

func requiredString(object github.Object, key, source string) (string, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return "", fmt.Errorf("%w: %s.%s", ErrMissingField, source, key)
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("%w: %s.%s must be a string, got %T", ErrInvalidField, source, key, value)
	}
	if text == "" {
		return "", fmt.Errorf("%w: %s.%s is empty", ErrMissingField, source, key)
	}
	return text, nil
}

func requiredInteger(object github.Object, key, source string) (int64, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return 0, fmt.Errorf("%w: %s.%s", ErrMissingField, source, key)
	}
	number, ok := integer(value)
	if !ok {
		return 0, fmt.Errorf("%w: %s.%s must be an integer, got %T", ErrInvalidField, source, key, value)
	}
	return number, nil
}

func requiredObject(object github.Object, key, source string) (github.Object, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return nil, fmt.Errorf("%w: %s.%s", ErrMissingField, source, key)
	}
	nested, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s.%s must be an object, got %T", ErrInvalidField, source, key, value)
	}
	return nested, nil
}

func optionalObject(object github.Object, key, source string) (github.Object, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return github.Object{}, nil
	}
	nested, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s.%s must be an object, got %T", ErrInvalidField, source, key, value)
	}
	return nested, nil
}

func optionalStringList(object github.Object, key, source string) ([]string, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return nil, nil
	}
	items, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s.%s must be an array, got %T", ErrInvalidField, source, key, value)
	}
	out := make([]string, 0, len(items))
	for i, item := range items {
		text, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("%w: %s.%s[%d] must be a string, got %T", ErrInvalidField, source, key, i, item)
		}
		out = append(out, text)
	}
	return out, nil
}

func (r *responseReader) raw(object github.Object, source, key string) (any, bool) {
	if r.err != nil {
		return nil, false
	}
	value, ok := object[key]
	if !ok || value == nil {
		r.err = fmt.Errorf("%w: %s.%s", ErrMissingField, source, key)
		return nil, false
	}
	return value, true
}

type responseReader struct{ err error }

func (r *responseReader) string(object github.Object, source, key string) string {
	value, ok := r.raw(object, source, key)
	if !ok {
		return ""
	}
	text, ok := value.(string)
	if !ok {
		r.err = fmt.Errorf("%w: %s.%s must be a string, got %T", ErrInvalidField, source, key, value)
		return ""
	}
	if text == "" {
		r.err = fmt.Errorf("%w: %s.%s is empty", ErrMissingField, source, key)
	}
	return text
}

func (r *responseReader) integer(object github.Object, source, key string) int64 {
	value, ok := r.raw(object, source, key)
	if !ok {
		return 0
	}
	number, ok := integer(value)
	if !ok {
		r.err = fmt.Errorf("%w: %s.%s must be an integer, got %T", ErrInvalidField, source, key, value)
	}
	return number
}

func (r *responseReader) boolean(object github.Object, source, key string) bool {
	value, ok := r.raw(object, source, key)
	if !ok {
		return false
	}
	flag, ok := value.(bool)
	if !ok {
		r.err = fmt.Errorf("%w: %s.%s must be a boolean, got %T", ErrInvalidField, source, key, value)
	}
	return flag
}

func (r *responseReader) object(object github.Object, source, key string) github.Object {
	value, ok := r.raw(object, source, key)
	if !ok {
		return github.Object{}
	}
	nested, ok := value.(map[string]any)
	if !ok {
		r.err = fmt.Errorf("%w: %s.%s must be an object, got %T", ErrInvalidField, source, key, value)
		return github.Object{}
	}
	return nested
}

func integer(value any) (int64, bool) {
	switch number := value.(type) {
	case json.Number:
		parsed, err := number.Int64()
		return parsed, err == nil
	case float64:
		if number != math.Trunc(number) || number > math.MaxInt64 || number < math.MinInt64 {
			return 0, false
		}
		return int64(number), true
	case int:
		return int64(number), true
	case int64:
		return number, true
	default:
		return 0, false
	}
}

func wrapCall(err error, call string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", call, err)
}
