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

// Package sourcecommon contains source-attestation models shared by versioned
// source predicates.
package sourcecommon

import (
	"errors"
	"fmt"
	"strings"
)

const (
	// BypassActorUser identifies a bypass grant for an individual user.
	BypassActorUser = "user"

	Tier1Protected = "tier1-protected"
	Tier2          = "tier2"
	Untiered       = "untiered"
)

var ErrIncompleteControls = errors.New("sourcecommon: control evidence is incomplete")

// ControlTier is the coarse protection tier derived from observed controls.
type ControlTier string

const (
	ControlTierTier1Protected ControlTier = Tier1Protected
	ControlTierTier2          ControlTier = Tier2
	ControlTierUntiered       ControlTier = Untiered
)

// IsValid reports whether t is one of the source control tiers.
func (t ControlTier) IsValid() bool {
	switch t {
	case ControlTierTier1Protected, ControlTierTier2, ControlTierUntiered:
		return true
	default:
		return false
	}
}

// BypassActor identifies an actor allowed to bypass branch controls. The mode
// and scope values preserve the source observed by the producer.
type BypassActor struct {
	ActorType    string   `json:"actorType"    jsonschema:"required,minLength=1"`
	ActorID      string   `json:"actorID"      jsonschema:"required,minLength=1"`
	BypassModes  []string `json:"bypassModes"  jsonschema:"required,minItems=1,minLength=1"`
	BypassScopes []string `json:"bypassScopes" jsonschema:"required,minItems=1,minLength=1"`
}

// ObservedControls is a single observation of the controls used for tier
// derivation. EvidenceComplete is internal state and is not serialized.
type ObservedControls struct {
	RequiredApprovals       int           `json:"requiredApprovals"       jsonschema:"required,minimum=0"`
	RequiresCodeownerReview bool          `json:"requiresCodeownerReview" jsonschema:"required"`
	LinearHistory           bool          `json:"linearHistory"           jsonschema:"required"`
	DismissStaleApprovals   bool          `json:"dismissStaleApprovals"   jsonschema:"required"`
	RestrictsForcePush      bool          `json:"restrictsForcePush"      jsonschema:"required"`
	BypassActors            []BypassActor `json:"bypassActors"            jsonschema:"required"`
	EvidenceComplete        bool          `json:"-"`
}

// Validate checks the structural invariants for an observed controls value.
func (c ObservedControls) Validate() error {
	if c.RequiredApprovals < 0 {
		return errors.New("sourcecommon: requiredApprovals must be non-negative")
	}
	if c.BypassActors == nil {
		return errors.New("sourcecommon: bypassActors must be present; use an empty array when none are allowed")
	}
	for i, actor := range c.BypassActors {
		if strings.TrimSpace(actor.ActorType) == "" {
			return fmt.Errorf("sourcecommon: bypass actor %d must include actor type", i)
		}
		if strings.TrimSpace(actor.ActorID) == "" {
			return fmt.Errorf("sourcecommon: bypass actor %d must include actor ID", i)
		}
		if err := validateStringList(actor.BypassModes); err != nil {
			return fmt.Errorf("sourcecommon: bypass actor %d modes: %w", i, err)
		}
		if err := validateStringList(actor.BypassScopes); err != nil {
			return fmt.Errorf("sourcecommon: bypass actor %d scopes: %w", i, err)
		}
	}
	return nil
}

// DeriveTier classifies complete controls. Explicit individual user bypass
// actors are narrow; all other and unknown actor kinds are treated as broad.
func DeriveTier(controls ObservedControls) (string, error) {
	if !controls.EvidenceComplete || controls.BypassActors == nil {
		return "", ErrIncompleteControls
	}
	if err := controls.Validate(); err != nil {
		return "", err
	}

	if controls.RequiredApprovals == 0 {
		return Untiered, nil
	}
	if controls.RequiredApprovals >= 2 &&
		controls.RequiresCodeownerReview &&
		controls.LinearHistory &&
		controls.DismissStaleApprovals &&
		controls.RestrictsForcePush &&
		!hasBroadBypassActor(controls.BypassActors) {
		return Tier1Protected, nil
	}
	return Tier2, nil
}

func hasBroadBypassActor(actors []BypassActor) bool {
	for _, actor := range actors {
		if strings.ToLower(strings.TrimSpace(actor.ActorType)) != BypassActorUser {
			return true
		}
	}
	return false
}

func validateStringList(values []string) error {
	if len(values) == 0 {
		return errors.New("at least one value is required")
	}
	for i, value := range values {
		if strings.TrimSpace(value) == "" {
			return fmt.Errorf("value at index %d must not be empty", i)
		}
	}
	return nil
}
