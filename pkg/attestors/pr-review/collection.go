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

package prreview

import (
	"context"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/thomsonreuters/stamp/pkg/attestors/githubsource"
	"github.com/thomsonreuters/stamp/pkg/clients/github"
	"golang.org/x/sync/errgroup"
)

// evidence holds the raw GitHub responses the predicate is derived from.
type evidence struct {
	collectedAt      time.Time
	repository       github.Object
	pullRequest      github.Object
	reviews          []github.Object
	timeline         []github.Object
	commit           github.Object
	rulesets         []github.Object
	teams            map[int64]github.Object
	users            map[int64]github.Object
	ruleSuites       []github.Object
	ruleSuitesStatus int
}

// collect uses the shared source collector, then resolves the named reviewers
// required only by the pr-review predicate.
func (a *Attestor) collect(ctx context.Context) (*evidence, error) {
	snapshot, err := githubsource.Collect(ctx, a.client, githubsource.Options{
		Owner:       a.config.Owner,
		Repository:  a.config.Repo,
		PullRequest: a.config.PullRequest,
		Now:         a.now,
		Logger:      a.logger,
	})
	if err != nil {
		return nil, err
	}

	ev := &evidence{
		collectedAt:      snapshot.CollectedAt,
		repository:       snapshot.Repository,
		pullRequest:      snapshot.PullRequest,
		reviews:          snapshot.Reviews,
		timeline:         snapshot.Timeline,
		commit:           snapshot.Commit,
		rulesets:         snapshot.Rulesets,
		teams:            make(map[int64]github.Object),
		users:            make(map[int64]github.Object),
		ruleSuites:       snapshot.RuleSuites,
		ruleSuitesStatus: snapshot.RuleSuitesStatus,
	}
	if err := a.resolveReviewers(ctx, ev, snapshot.OrganizationID); err != nil {
		return nil, err
	}
	return ev, nil
}

type pullRequestRule struct {
	ruleset    github.Object
	src        string
	parameters github.Object
}

// pullRequestRules returns every pull_request rule of the applicable rulesets in ruleset order.
func pullRequestRules(r *fieldReader, rulesets []github.Object) []pullRequestRule {
	var rules []pullRequestRule
	for i, ruleset := range rulesets {
		src := fmt.Sprintf("rulesets[%d]", i)
		if rulesetID, ok := toInt64(ruleset["id"]); ok {
			src = fmt.Sprintf("ruleset[%d]", rulesetID)
		}
		for j, rule := range r.objects(r.optArray(ruleset, src, "rules"), src+".rules") {
			ruleSrc := fmt.Sprintf("%s.rules[%d]", src, j)
			ruleType, _ := rule["type"].(string)
			if ruleType != ruleTypePullRequest {
				continue
			}
			rules = append(rules, pullRequestRule{
				ruleset:    ruleset,
				src:        src,
				parameters: r.optObject(rule, ruleSrc, "parameters"),
			})
		}
	}
	return rules
}

// resolveReviewers looks up every Team and User named by a required_reviewers entry, by numeric ID.
func (a *Attestor) resolveReviewers(ctx context.Context, ev *evidence, orgID int64) error {
	r := &fieldReader{}
	var teamIDs, userIDs []int64
	for _, rule := range pullRequestRules(r, ev.rulesets) {
		paramSrc := rule.src + ".parameters"
		for i, required := range r.objects(r.optArray(rule.parameters, paramSrc, "required_reviewers"), paramSrc+".required_reviewers") {
			src := fmt.Sprintf("%s.required_reviewers[%d].reviewer", paramSrc, i)
			reviewer := r.object(required, src, "reviewer")
			reviewerID := r.integer(reviewer, src, "id")
			switch reviewerType, _ := reviewer["type"].(string); reviewerType {
			case reviewerTypeTeam:
				teamIDs = append(teamIDs, reviewerID)
			case reviewerTypeUser:
				userIDs = append(userIDs, reviewerID)
			}
		}
	}
	if r.err != nil {
		return r.err
	}
	slices.Sort(teamIDs)
	slices.Sort(userIDs)
	teamIDs, userIDs = slices.Compact(teamIDs), slices.Compact(userIDs)

	ev.teams = make(map[int64]github.Object, len(teamIDs))
	ev.users = make(map[int64]github.Object, len(userIDs))
	var mu sync.Mutex
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(maxConcurrentRequests)
	for _, teamID := range teamIDs {
		group.Go(func() error {
			team, err := a.client.GetTeamByID(groupCtx, orgID, teamID)
			if err != nil {
				return wrapCall(err, fmt.Sprintf("get team %d", teamID))
			}
			mu.Lock()
			defer mu.Unlock()
			ev.teams[teamID] = team
			return nil
		})
	}
	for _, userID := range userIDs {
		group.Go(func() error {
			user, err := a.client.GetUserByID(groupCtx, userID)
			if err != nil {
				return wrapCall(err, fmt.Sprintf("get user %d", userID))
			}
			mu.Lock()
			defer mu.Unlock()
			ev.users[userID] = user
			return nil
		})
	}
	return group.Wait()
}

func wrapCall(err error, call string) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("%s: %w", call, err)
}
