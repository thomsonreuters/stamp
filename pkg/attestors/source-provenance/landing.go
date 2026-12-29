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
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/thomsonreuters/stamp/pkg/attestors/githubsource"
	"github.com/thomsonreuters/stamp/pkg/clients/github"
	prpredicate "github.com/thomsonreuters/stamp/pkg/predicates/pr-review/v1"
	sourcepredicate "github.com/thomsonreuters/stamp/pkg/predicates/source-provenance/v1"
)

type landingKind string

const (
	landingKindPromotion   landingKind = "promotion"
	landingKindIntegration landingKind = "integration"
)

var (
	ErrInvalidLanding    = errors.New("source-provenance: invalid landing")
	ErrIdentityLanding   = errors.New("source-provenance: identity landing cannot have a reviewed-parent bridge")
	ErrUnsupportedRebase = errors.New("source-provenance: multi-commit rebase integration is unsupported")
)

func deriveLanding(
	snapshot *githubsource.Snapshot,
	kind landingKind,
) (string, []sourcepredicate.ParentRevision, error) {
	if snapshot == nil {
		return "", nil, fmt.Errorf("%w: snapshot is missing", ErrInvalidLanding)
	}
	if kind != landingKindPromotion && kind != landingKindIntegration {
		return "", nil, fmt.Errorf("%w: landing-kind must be promotion or integration", ErrInvalidLanding)
	}

	parentSHAs, err := commitParentSHAs(snapshot.Commit)
	if err != nil {
		return "", nil, err
	}
	if !validCommitSHA(snapshot.HeadSHA) || !validCommitSHA(snapshot.LandedSHA) {
		return "", nil, fmt.Errorf("%w: pull request head and landed commit must be valid git SHAs", ErrInvalidLanding)
	}

	var messageErr error
	mergeStrategy := prpredicate.LandingMethod(
		len(parentSHAs),
		snapshot.LandedSHA,
		snapshot.HeadSHA,
		snapshot.PullRequestNumber,
		func() string {
			commitData, ok := snapshot.Commit["commit"].(map[string]any)
			if !ok {
				messageErr = fmt.Errorf("%w: commit.commit must be an object", githubsource.ErrInvalidField)
				return ""
			}
			message, ok := commitData["message"].(string)
			if !ok || message == "" {
				messageErr = fmt.Errorf("%w: commit.commit.message must be a non-empty string", githubsource.ErrMissingField)
				return ""
			}
			return message
		},
	)
	if messageErr != nil {
		return "", nil, messageErr
	}
	if mergeStrategy == "" {
		return "", nil, fmt.Errorf("%w: unable to determine merge strategy from the landing snapshot", ErrInvalidLanding)
	}

	edges, err := deriveParentEdges(snapshot, kind, mergeStrategy, parentSHAs)
	if err != nil {
		return "", nil, err
	}
	return mergeStrategy, edges, nil
}

func deriveParentEdges(
	snapshot *githubsource.Snapshot,
	kind landingKind,
	mergeStrategy string,
	commitParents []string,
) ([]sourcepredicate.ParentRevision, error) {
	if snapshot.HeadSHA == snapshot.LandedSHA {
		return nil, ErrIdentityLanding
	}

	head, err := requiredObject(snapshot.PullRequest, "head", "pull_request")
	if err != nil {
		return nil, err
	}
	headRef, err := requiredString(head, "ref", "pull_request.head")
	if err != nil {
		return nil, err
	}
	headRepo, err := requiredObject(head, "repo", "pull_request.head")
	if err != nil {
		return nil, err
	}
	headRepositoryURL, err := requiredString(headRepo, "html_url", "pull_request.head.repo")
	if err != nil {
		return nil, err
	}
	reviewedURI, err := branchURI(headRepositoryURL, headRef)
	if err != nil {
		return nil, err
	}
	edges := []sourcepredicate.ParentRevision{{
		URI:    reviewedURI,
		Digest: map[string]string{"gitCommit": snapshot.HeadSHA},
	}}
	if kind == landingKindPromotion {
		err = validateRuleSuiteEvidence(snapshot, "", false)
		if err != nil {
			return nil, err
		}
		return edges, nil
	}

	if len(commitParents) == 0 {
		return nil, fmt.Errorf("%w: integration landing commit has no first parent", ErrInvalidLanding)
	}
	if mergeStrategy == sourcepredicate.MergeStrategyMerge {
		if len(commitParents) < 2 || commitParents[1] != snapshot.HeadSHA {
			return nil, fmt.Errorf("%w: merge commit second parent does not match pull_request.head.sha", ErrInvalidLanding)
		}
	}
	if mergeStrategy == sourcepredicate.MergeStrategyRebase {
		var commitCount int64
		commitCount, err = requiredInteger(snapshot.PullRequest, "commits", "pull_request")
		if err != nil {
			return nil, err
		}
		if commitCount > 1 {
			return nil, ErrUnsupportedRebase
		}
		if commitCount != 1 {
			return nil, fmt.Errorf("%w: pull_request.commits must equal 1 for rebase integration", ErrInvalidLanding)
		}
	}

	continuitySHA := commitParents[0]
	if !validCommitSHA(continuitySHA) {
		return nil, fmt.Errorf("%w: commit.parents[0].sha is not a valid git SHA", ErrInvalidLanding)
	}
	err = validateRuleSuiteEvidence(snapshot, continuitySHA, true)
	if err != nil {
		return nil, err
	}

	baseRepositoryURL, err := requiredString(snapshot.Repository, "html_url", "repository")
	if err != nil {
		return nil, err
	}
	continuityURI, err := branchURI(baseRepositoryURL, snapshot.BaseRef)
	if err != nil {
		return nil, err
	}
	edges = append(edges, sourcepredicate.ParentRevision{
		URI:    continuityURI,
		Digest: map[string]string{"gitCommit": continuitySHA},
		Annotations: map[string]any{
			sourcepredicate.ParentRoleAnnotation: sourcepredicate.ParentRoleContinuityParent,
		},
	})
	return edges, nil
}

func validateRuleSuiteEvidence(snapshot *githubsource.Snapshot, continuitySHA string, checkBeforeSHA bool) error {
	if snapshot.RuleSuitesStatus == http.StatusNotFound {
		return nil
	}
	if snapshot.RuleSuitesStatus != 0 {
		return fmt.Errorf("%w: unexpected rule-suite status %d", githubsource.ErrInconsistentSnapshot, snapshot.RuleSuitesStatus)
	}
	if len(snapshot.RuleSuites) == 0 {
		return fmt.Errorf("%w: no rule suite was returned for landed commit %s", githubsource.ErrInconsistentSnapshot, snapshot.LandedSHA)
	}

	expectedRef := "refs/heads/" + snapshot.BaseRef
	passingSuiteFound := false
	for i, suite := range snapshot.RuleSuites {
		source := fmt.Sprintf("ruleSuites[%d]", i)
		ref, err := requiredString(suite, "ref", source)
		if err != nil {
			return err
		}
		afterSHA, err := requiredString(suite, "after_sha", source)
		if err != nil {
			return err
		}
		beforeSHA, err := requiredString(suite, "before_sha", source)
		if err != nil {
			return err
		}
		result, err := requiredString(suite, "result", source)
		if err != nil {
			return err
		}
		evaluationResult, err := requiredString(suite, "evaluation_result", source)
		if err != nil {
			return err
		}
		if ref != expectedRef || afterSHA != snapshot.LandedSHA {
			return fmt.Errorf("%w: %s does not describe the landed commit on %s",
				githubsource.ErrInconsistentSnapshot, source, expectedRef)
		}
		if checkBeforeSHA && beforeSHA != continuitySHA {
			return fmt.Errorf("%w: %s.before_sha does not match commit.parents[0].sha",
				githubsource.ErrInconsistentSnapshot, source)
		}
		if result == "pass" && evaluationResult == "pass" {
			passingSuiteFound = true
		}
	}
	if !passingSuiteFound {
		return fmt.Errorf("%w: no passing rule suite was returned for landed commit %s",
			githubsource.ErrInconsistentSnapshot, snapshot.LandedSHA)
	}
	return nil
}

func commitParentSHAs(commit github.Object) ([]string, error) {
	value, ok := commit["parents"]
	if !ok || value == nil {
		return nil, fmt.Errorf("%w: commit.parents", githubsource.ErrMissingField)
	}
	parents, ok := value.([]any)
	if !ok {
		return nil, fmt.Errorf("%w: commit.parents must be an array, got %T", githubsource.ErrInvalidField, value)
	}
	shas := make([]string, 0, len(parents))
	for i, item := range parents {
		parent, ok := item.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%w: commit.parents[%d] must be an object, got %T",
				githubsource.ErrInvalidField, i, item)
		}
		sha, err := requiredString(parent, "sha", fmt.Sprintf("commit.parents[%d]", i))
		if err != nil {
			return nil, err
		}
		shas = append(shas, sha)
	}
	return shas, nil
}

func branchURI(repositoryURL, branch string) (string, error) {
	parsed, err := url.ParseRequestURI(repositoryURL)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" ||
		parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", fmt.Errorf("%w: repository URL must be an absolute HTTPS URL", ErrInvalidLanding)
	}
	if strings.TrimSpace(branch) != branch || branch == "" || strings.ContainsAny(branch, "?#") {
		return "", fmt.Errorf("%w: branch ref is invalid", ErrInvalidLanding)
	}
	repositoryURI := strings.TrimSuffix(parsed.String(), "/")
	return "git+" + repositoryURI + "@refs/heads/" + branch, nil
}

func requiredString(object github.Object, key, source string) (string, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return "", fmt.Errorf("%w: %s.%s", githubsource.ErrMissingField, source, key)
	}
	text, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("%w: %s.%s must be a string, got %T",
			githubsource.ErrInvalidField, source, key, value)
	}
	if text == "" {
		return "", fmt.Errorf("%w: %s.%s is empty", githubsource.ErrMissingField, source, key)
	}
	return text, nil
}

func requiredObject(object github.Object, key, source string) (github.Object, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return nil, fmt.Errorf("%w: %s.%s", githubsource.ErrMissingField, source, key)
	}
	nested, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%w: %s.%s must be an object, got %T",
			githubsource.ErrInvalidField, source, key, value)
	}
	return nested, nil
}

func requiredInteger(object github.Object, key, source string) (int64, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return 0, fmt.Errorf("%w: %s.%s", githubsource.ErrMissingField, source, key)
	}
	switch number := value.(type) {
	case json.Number:
		count, err := number.Int64()
		if err == nil {
			return count, nil
		}
	case int:
		return int64(number), nil
	case int64:
		return number, nil
	case float64:
		if number == float64(int64(number)) {
			return int64(number), nil
		}
	}
	return 0, fmt.Errorf("%w: %s.%s must be an integer, got %T",
		githubsource.ErrInvalidField, source, key, value)
}

func validCommitSHA(sha string) bool {
	if len(sha) != 40 && len(sha) != 64 || strings.ToLower(sha) != sha {
		return false
	}
	_, err := hex.DecodeString(sha)
	return err == nil
}
