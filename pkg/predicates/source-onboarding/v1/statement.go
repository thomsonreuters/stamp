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

package v1

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/predicates/sourcecommon"
)

// BypassActorUser is the canonical actor kind for an individually identified
// user; other actor kinds are conservatively classified as broad.
const BypassActorUser = sourcecommon.BypassActorUser

var (
	ErrIncompleteControls = sourcecommon.ErrIncompleteControls
	ErrInvalidCommit      = errors.New("source-onboarding: invalid branch-tip gitCommit digest")
	ErrTierMismatch       = errors.New("source-onboarding: predicate tier does not match observed controls")
)

// ObservedControls aliases the source-attestation-wide controls model.
type ObservedControls = sourcecommon.ObservedControls

// DeriveTier retains the onboarding package API while using the shared source
// controls policy.
func DeriveTier(controls ObservedControls) (string, error) {
	return sourcecommon.DeriveTier(controls)
}

// BuildStatement binds the predicate to the observed branch-tip commit and
// emits the source-onboarding in-toto statement.
func BuildStatement(predicate Predicate, branchTipCommit string) (*intoto.Statement, error) {
	if err := predicate.Validate(); err != nil {
		return nil, fmt.Errorf("source-onboarding: invalid predicate: %w", err)
	}
	if !validGitCommitDigest(branchTipCommit) {
		return nil, ErrInvalidCommit
	}
	derivedTier, err := sourcecommon.DeriveTier(ObservedControls{
		RequiredApprovals:       predicate.RequiredApprovals,
		RequiresCodeownerReview: predicate.RequiresCodeownerReview,
		LinearHistory:           predicate.LinearHistory,
		DismissStaleApprovals:   predicate.DismissStaleApprovals,
		RestrictsForcePush:      predicate.RestrictsForcePush,
		BypassActors:            predicate.BypassActors,
		EvidenceComplete:        true,
	})
	if err != nil {
		return nil, err
	}
	if predicate.Tier != derivedTier {
		return nil, fmt.Errorf("%w: got %q, want %q", ErrTierMismatch, predicate.Tier, derivedTier)
	}

	subject := intoto.Subject{
		Name:   predicate.Repository + "@" + predicate.Branch,
		Digest: map[string]string{"gitCommit": branchTipCommit},
	}
	statement, err := intoto.NewStatement(PredicateURI, predicate, []intoto.Subject{subject})
	if err != nil {
		return nil, fmt.Errorf("source-onboarding: create statement: %w", err)
	}
	return statement, nil
}

func validGitCommitDigest(digest string) bool {
	if len(digest) != 40 && len(digest) != 64 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}
