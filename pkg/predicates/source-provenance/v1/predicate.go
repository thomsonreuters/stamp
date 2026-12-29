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

// Package v1 defines the source-provenance bridge between a landed commit and
// the revisions its pull request reviewed or integrated.
package v1

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	prpredicate "github.com/thomsonreuters/stamp/pkg/predicates/pr-review/v1"
	"github.com/thomsonreuters/stamp/pkg/predicates/sourcecommon"
)

const (
	// PredicateURI is the source-provenance predicate type URI.
	PredicateURI = "https://attestations.thomsonreuters.com/source-provenance/v1"

	// BridgeDependenciesPath is the path used by source-profile bridges.
	BridgeDependenciesPath = "predicate.reviewedParentRevisions"

	// ParentRoleAnnotation is the in-toto annotation key identifying a parent edge's role.
	ParentRoleAnnotation       = "role"
	ParentRoleReviewedHead     = "reviewed-head"
	ParentRoleContinuityParent = "continuity-parent"
)

const (
	MergeStrategyMerge  = prpredicate.LandingMethodMerge
	MergeStrategySquash = prpredicate.LandingMethodSquash
	MergeStrategyRebase = prpredicate.LandingMethodRebase
)

var (
	ErrInvalidPredicate = errors.New("source-provenance: invalid predicate")
	ErrInvalidStatement = errors.New("source-provenance: invalid statement")
)

// Predicate is the source-provenance/v1 predicate.
type Predicate struct {
	MergedRevision            MergedRevision                `json:"mergedRevision"            jsonschema:"required"`
	MergeStrategy             string                        `json:"mergeStrategy"             jsonschema:"required,enum=merge,enum=squash,enum=rebase"`
	ReviewedParentRevisions   []ParentRevision              `json:"reviewedParentRevisions"   jsonschema:"required,minItems=1"`
	PullRequest               string                        `json:"pullRequest"               jsonschema:"required,format=uri"`
	MergedBy                  string                        `json:"mergedBy"                  jsonschema:"required,minLength=1"`
	MergedAt                  string                        `json:"mergedAt"                  jsonschema:"required,format=date-time"`
	ActualApprovals           int                           `json:"actualApprovals"           jsonschema:"required,minimum=0"`
	ClaimedTier               sourcecommon.ControlTier      `json:"claimedTier"               jsonschema:"required"`
	ClaimedRequiredApprovals  int                           `json:"claimedRequiredApprovals"  jsonschema:"required,minimum=0"`
	ObservedRequiredApprovals int                           `json:"observedRequiredApprovals" jsonschema:"required,minimum=0"`
	ObservedControls          sourcecommon.ObservedControls `json:"observedControls"          jsonschema:"required"`
}

// MergedRevision identifies the landed commit and the destination branch.
type MergedRevision struct {
	Ref    string            `json:"ref"    jsonschema:"required,minLength=12,pattern=^refs/heads/.+$"`
	Digest map[string]string `json:"digest" jsonschema:"required,minProperties=1"`
}

// ParentRevision is an in-toto resource descriptor for a reviewed or
// continuity parent. An omitted role annotation means reviewed-head.
type ParentRevision struct {
	URI         string            `json:"uri"                   jsonschema:"required,minLength=1"`
	Digest      map[string]string `json:"digest"                jsonschema:"required,minProperties=1"`
	Annotations map[string]any    `json:"annotations,omitempty"`
}

// Validate checks the source-provenance invariants that are not fully
// expressible in JSON Schema.
func (p Predicate) Validate() error {
	if !validBranchRef(p.MergedRevision.Ref) {
		return invalidf("mergedRevision.ref must be a full refs/heads/... ref")
	}
	if err := validateGitCommitSet(p.MergedRevision.Digest, "mergedRevision.digest"); err != nil {
		return err
	}
	switch p.MergeStrategy {
	case MergeStrategyMerge, MergeStrategySquash, MergeStrategyRebase:
	default:
		return invalidf("mergeStrategy must be merge, squash, or rebase")
	}
	if err := validateHTTPSURL(p.PullRequest, "pullRequest"); err != nil {
		return err
	}
	if strings.TrimSpace(p.MergedBy) == "" {
		return invalidf("mergedBy is required")
	}
	if !strings.HasSuffix(p.MergedAt, "Z") && !strings.HasSuffix(p.MergedAt, "+00:00") {
		return invalidf("mergedAt must use the UTC offset")
	}
	_, err := time.Parse(time.RFC3339, p.MergedAt)
	if err != nil {
		return invalidf("mergedAt must be RFC 3339: %v", err)
	}
	if p.ActualApprovals < 0 || p.ClaimedRequiredApprovals < 0 || p.ObservedRequiredApprovals < 0 {
		return invalidf("approval counts must be non-negative")
	}
	if !p.ClaimedTier.IsValid() {
		return invalidf("claimedTier is invalid: %q", p.ClaimedTier)
	}
	if err := p.ObservedControls.Validate(); err != nil {
		return fmt.Errorf("%w: observedControls: %w", ErrInvalidPredicate, err)
	}
	if p.ObservedControls.RequiredApprovals != p.ObservedRequiredApprovals {
		return invalidf("observedControls.requiredApprovals (%d) must equal observedRequiredApprovals (%d)",
			p.ObservedControls.RequiredApprovals, p.ObservedRequiredApprovals)
	}

	reviewedHeads, continuityParents := 0, 0
	seen := make(map[string]struct{}, len(p.ReviewedParentRevisions))
	mergedDigest := p.MergedRevision.Digest["gitCommit"]
	for i, parent := range p.ReviewedParentRevisions {
		if err := validateParentURI(parent.URI, i); err != nil {
			return err
		}
		if err := validateGitCommitSet(parent.Digest, fmt.Sprintf("reviewedParentRevisions[%d].digest", i)); err != nil {
			return err
		}
		parentDigest := parent.Digest["gitCommit"]
		if parentDigest == mergedDigest {
			return invalidf("reviewedParentRevisions[%d] refers to mergedRevision", i)
		}
		identity := parent.URI + "\x00" + parentDigest
		if _, duplicate := seen[identity]; duplicate {
			return invalidf("reviewedParentRevisions[%d] duplicates an earlier parent", i)
		}
		seen[identity] = struct{}{}

		role, err := parent.role()
		if err != nil {
			return invalidf("reviewedParentRevisions[%d]: %v", i, err)
		}
		switch role {
		case ParentRoleReviewedHead:
			reviewedHeads++
		case ParentRoleContinuityParent:
			continuityParents++
		default:
			return invalidf("reviewedParentRevisions[%d] has unsupported role %q", i, role)
		}
	}
	if reviewedHeads != 1 {
		return invalidf("reviewedParentRevisions must contain exactly one reviewed-head edge")
	}
	if continuityParents > 1 {
		return invalidf("reviewedParentRevisions may contain at most one continuity-parent edge")
	}
	return nil
}

func (p ParentRevision) role() (string, error) {
	if p.Annotations == nil {
		return ParentRoleReviewedHead, nil
	}
	value, ok := p.Annotations[ParentRoleAnnotation]
	if !ok {
		return ParentRoleReviewedHead, nil
	}
	role, ok := value.(string)
	if !ok || strings.TrimSpace(role) == "" {
		return "", errors.New("role annotation must be a non-empty string")
	}
	return role, nil
}

// Schema returns the JSON Schema for the predicate.
func Schema() *jsonschema.Schema {
	reflector := &jsonschema.Reflector{
		AllowAdditionalProperties:  false,
		DoNotReference:             true,
		ExpandedStruct:             true,
		RequiredFromJSONSchemaTags: true,
	}
	schema := reflector.Reflect(&Predicate{})
	schema.Title = "Source Provenance v1"
	schema.Description = "Merge-pinned source review and continuity bridge"
	claimedTierSchema, ok := schema.Properties.Get("claimedTier")
	if !ok {
		panic("source-provenance schema is missing claimedTier")
	}
	claimedTierSchema.Enum = []any{
		sourcecommon.Tier1Protected,
		sourcecommon.Tier2,
		sourcecommon.Untiered,
	}
	mergedAtSchema, ok := schema.Properties.Get("mergedAt")
	if !ok {
		panic("source-provenance schema is missing mergedAt")
	}
	mergedAtSchema.Pattern = `(Z|\+00:00)$`
	parentsSchema, ok := schema.Properties.Get("reviewedParentRevisions")
	if !ok || parentsSchema.Items == nil {
		panic("source-provenance schema is missing reviewedParentRevisions items")
	}
	annotationsSchema, ok := parentsSchema.Items.Properties.Get("annotations")
	if !ok {
		panic("source-provenance schema is missing parent annotations")
	}
	annotationsSchema.PatternProperties = map[string]*jsonschema.Schema{
		"^role$": {
			Type: "string",
			Enum: []any{ParentRoleReviewedHead, ParentRoleContinuityParent},
		},
	}
	return schema
}

// BuildStatement validates the predicate and binds its merged revision as the
// sole in-toto subject.
func BuildStatement(predicate Predicate, repositoryURL string) (*intoto.Statement, error) {
	if err := predicate.Validate(); err != nil {
		return nil, err
	}
	if err := validateHTTPSURL(repositoryURL, "repositoryURL"); err != nil {
		return nil, err
	}
	subject := intoto.Subject{
		Name:   repositoryURL + "@" + predicate.MergedRevision.Ref,
		Digest: map[string]string{"gitCommit": predicate.MergedRevision.Digest["gitCommit"]},
	}
	statement, err := intoto.NewStatement(PredicateURI, predicate, []intoto.Subject{subject})
	if err != nil {
		return nil, fmt.Errorf("%w: create statement: %w", ErrInvalidStatement, err)
	}
	return statement, nil
}

func validateGitCommitSet(digest map[string]string, field string) error {
	if len(digest) != 1 {
		return invalidf("%s must contain exactly one gitCommit digest", field)
	}
	commit, ok := digest["gitCommit"]
	if !ok || (len(commit) != 40 && len(commit) != 64) || strings.ToLower(commit) != commit {
		return invalidf("%s.gitCommit must be a lowercase SHA-1 or SHA-256 digest", field)
	}
	if _, err := hex.DecodeString(commit); err != nil {
		return invalidf("%s.gitCommit must be hexadecimal", field)
	}
	return nil
}

func validateParentURI(value string, index int) error {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "git+https" || parsed.Host == "" ||
		!strings.Contains(parsed.Path, "@refs/heads/") {
		return invalidf("reviewedParentRevisions[%d].uri must identify a git+https branch resource", index)
	}
	return nil
}

func validateHTTPSURL(value, field string) error {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return invalidf("%s must be an absolute HTTPS URL", field)
	}
	return nil
}

func validBranchRef(value string) bool {
	return strings.HasPrefix(value, "refs/heads/") && len(value) > len("refs/heads/") &&
		strings.TrimSpace(value) == value
}

func invalidf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidPredicate, fmt.Sprintf(format, args...))
}
