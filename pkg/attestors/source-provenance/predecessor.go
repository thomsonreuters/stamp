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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/thomsonreuters/stamp/pkg/attestors/githubsource"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	onboarding "github.com/thomsonreuters/stamp/pkg/predicates/source-onboarding/v1"
	sourcepredicate "github.com/thomsonreuters/stamp/pkg/predicates/source-provenance/v1"
	sourcecommon "github.com/thomsonreuters/stamp/pkg/predicates/sourcecommon"
)

type predecessorEnvelope struct {
	Type          string           `json:"_type"`
	Subject       []intoto.Subject `json:"subject"`
	PredicateType string           `json:"predicateType"`
	Predicate     json.RawMessage  `json:"predicate"`
}

type verifiedPredecessor struct {
	predicateType            string
	repository               string
	branch                   string
	subjectName              string
	claimedTier              sourcecommon.ControlTier
	claimedRequiredApprovals int
}

func loadPredecessor(path string) (*verifiedPredecessor, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("%w: reading statement file %q: %w", ErrInvalidPredecessor, path, err)
	}

	var envelope predecessorEnvelope
	if err := decodeStrictJSON(data, &envelope); err != nil {
		return nil, fmt.Errorf("%w: decoding statement: %w", ErrInvalidPredecessor, err)
	}
	if envelope.Type != intoto.StatementType {
		return nil, fmt.Errorf("%w: _type must be %q", ErrInvalidPredecessor, intoto.StatementType)
	}
	if len(envelope.Subject) != 1 {
		return nil, fmt.Errorf("%w: statement must have exactly one subject", ErrInvalidPredecessor)
	}
	if envelope.Predicate == nil {
		return nil, fmt.Errorf("%w: predicate is required", ErrInvalidPredecessor)
	}
	subject := envelope.Subject[0]
	if len(subject.Digest) != 1 {
		return nil, fmt.Errorf("%w: subject digest must contain exactly one gitCommit", ErrInvalidPredecessor)
	}
	digest, exists := subject.Digest["gitCommit"]
	if !exists || !validCommitSHA(digest) {
		return nil, fmt.Errorf("%w: subject digest must contain a valid gitCommit", ErrInvalidPredecessor)
	}
	if strings.TrimSpace(subject.Name) == "" {
		return nil, fmt.Errorf("%w: subject name is required", ErrInvalidPredecessor)
	}

	return parsePredecessor(envelope, subject, digest)
}

func parsePredecessor(
	envelope predecessorEnvelope,
	subject intoto.Subject,
	subjectDigest string,
) (*verifiedPredecessor, error) {
	switch envelope.PredicateType {
	case onboarding.PredicateURI:
		return parseOnboardingPredecessor(envelope.Predicate, subject)
	case sourcepredicate.PredicateURI:
		return parseProvenancePredecessor(envelope.Predicate, subject, subjectDigest)
	default:
		return nil, fmt.Errorf("%w: unsupported predicateType %q", ErrInvalidPredecessor, envelope.PredicateType)
	}
}

func parseOnboardingPredecessor(data json.RawMessage, subject intoto.Subject) (*verifiedPredecessor, error) {
	if err := requireJSONFields(data,
		"repository", "branch", "onboardingTime", "requiredApprovals",
		"requiresCodeownerReview", "linearHistory", "dismissStaleApprovals",
		"restrictsForcePush", "bypassActors", "tier", "continuity",
	); err != nil {
		return nil, fmt.Errorf("%w: source-onboarding predicate: %w", ErrInvalidPredecessor, err)
	}
	var predicate onboarding.Predicate
	if err := decodeStrictJSON(data, &predicate); err != nil {
		return nil, fmt.Errorf("%w: decoding source-onboarding predicate: %w", ErrInvalidPredecessor, err)
	}
	if err := predicate.Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid source-onboarding predicate: %w", ErrInvalidPredecessor, err)
	}
	derivedTier, err := onboarding.DeriveTier(sourcecommon.ObservedControls{
		RequiredApprovals:       predicate.RequiredApprovals,
		RequiresCodeownerReview: predicate.RequiresCodeownerReview,
		LinearHistory:           predicate.LinearHistory,
		DismissStaleApprovals:   predicate.DismissStaleApprovals,
		RestrictsForcePush:      predicate.RestrictsForcePush,
		BypassActors:            predicate.BypassActors,
		EvidenceComplete:        true,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: invalid source-onboarding controls: %w", ErrInvalidPredecessor, err)
	}
	if predicate.Tier != derivedTier {
		return nil, fmt.Errorf("%w: source-onboarding tier does not match its controls", ErrInvalidPredecessor)
	}
	if subject.Name != predicate.Repository+"@"+predicate.Branch {
		return nil, fmt.Errorf("%w: source-onboarding subject does not match its repository and branch",
			ErrInvalidPredecessor)
	}
	return &verifiedPredecessor{
		predicateType:            onboarding.PredicateURI,
		repository:               predicate.Repository,
		branch:                   predicate.Branch,
		subjectName:              subject.Name,
		claimedTier:              sourcecommon.ControlTier(predicate.Tier),
		claimedRequiredApprovals: predicate.RequiredApprovals,
	}, nil
}

func parseProvenancePredecessor(
	data json.RawMessage,
	subject intoto.Subject,
	subjectDigest string,
) (*verifiedPredecessor, error) {
	if err := requireJSONFields(data,
		"mergedRevision", "mergeStrategy", "reviewedParentRevisions", "pullRequest",
		"mergedBy", "mergedAt", "actualApprovals", "claimedTier",
		"claimedRequiredApprovals", "observedRequiredApprovals", "observedControls",
	); err != nil {
		return nil, fmt.Errorf("%w: source-provenance predicate: %w", ErrInvalidPredecessor, err)
	}
	var predicate sourcepredicate.Predicate
	if err := decodeStrictJSON(data, &predicate); err != nil {
		return nil, fmt.Errorf("%w: decoding source-provenance predicate: %w", ErrInvalidPredecessor, err)
	}
	if err := predicate.Validate(); err != nil {
		return nil, fmt.Errorf("%w: invalid source-provenance predicate: %w", ErrInvalidPredecessor, err)
	}
	if predicate.MergedRevision.Digest["gitCommit"] != subjectDigest {
		return nil, fmt.Errorf("%w: source-provenance subject digest does not match mergedRevision",
			ErrInvalidPredecessor)
	}
	repository, branch, err := parseProvenanceSubject(subject.Name, predicate.MergedRevision.Ref)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPredecessor, err)
	}
	return &verifiedPredecessor{
		predicateType:            sourcepredicate.PredicateURI,
		repository:               repository,
		branch:                   branch,
		subjectName:              subject.Name,
		claimedTier:              predicate.ClaimedTier,
		claimedRequiredApprovals: predicate.ClaimedRequiredApprovals,
	}, nil
}

func validatePredecessorForSnapshot(predecessor *verifiedPredecessor, snapshot *githubsource.Snapshot) error {
	expectedBranch := "refs/heads/" + snapshot.BaseRef
	var expectedRepository, expectedSubjectName string
	switch predecessor.predicateType {
	case onboarding.PredicateURI:
		expectedRepository = snapshot.RepositoryName
		expectedSubjectName = expectedRepository + "@" + expectedBranch
	case sourcepredicate.PredicateURI:
		expectedRepository = repositoryURL(snapshot)
		expectedSubjectName = expectedRepository + "@" + expectedBranch
	default:
		return fmt.Errorf("%w: unsupported predicateType %q", ErrInvalidPredecessor, predecessor.predicateType)
	}
	if predecessor.repository != expectedRepository {
		return fmt.Errorf("%w: repository %q does not match landing repository %q",
			ErrInvalidPredecessor, predecessor.repository, expectedRepository)
	}
	if predecessor.branch != expectedBranch || predecessor.subjectName != expectedSubjectName {
		return fmt.Errorf("%w: predecessor branch %q does not match landing base %q",
			ErrInvalidPredecessor, predecessor.branch, expectedBranch)
	}
	return nil
}

func parseProvenanceSubject(subjectName, expectedBranch string) (string, string, error) {
	suffix := "@" + expectedBranch
	if !strings.HasSuffix(subjectName, suffix) || len(subjectName) == len(suffix) {
		return "", "", errors.New("source-provenance subject must identify a repository branch")
	}
	repository := strings.TrimSuffix(subjectName, suffix)
	parsed, err := url.ParseRequestURI(repository)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", "", errors.New("source-provenance subject repository must be an absolute HTTPS URL")
	}
	if strings.TrimSuffix(parsed.Path, "/") == "" {
		return "", "", errors.New("source-provenance subject repository URL must include a repository path")
	}
	return repository, expectedBranch, nil
}

func decodeStrictJSON(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			return errors.New("trailing JSON value")
		}
		return err
	}
	return nil
}

func requireJSONFields(data []byte, fields ...string) error {
	var object map[string]json.RawMessage
	if err := json.Unmarshal(data, &object); err != nil {
		return err
	}
	for _, field := range fields {
		if _, exists := object[field]; !exists {
			return fmt.Errorf("required field %q is missing", field)
		}
	}
	return nil
}
