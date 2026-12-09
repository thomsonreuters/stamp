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

package github

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	"github.com/thomsonreuters/stamp/pkg/predicates/sourcecommon"
)

// ParseBranchControls converts full ruleset objects already filtered to active
// rulesets applying to one branch into a complete controls observation. The
// caller is responsible for retrieving full rulesets and resolving their
// branch/ref applicability. An empty input represents a successful read with
// no applicable rulesets.
func ParseBranchControls(rulesets []Object) (sourcecommon.ObservedControls, error) {
	controls := sourcecommon.ObservedControls{
		BypassActors: make([]sourcecommon.BypassActor, 0),
	}

	for i, ruleset := range rulesets {
		rulesetSource := fmt.Sprintf("rulesets[%d]", i)
		rules, err := objectArray(ruleset["rules"], rulesetSource+".rules")
		if err != nil {
			return sourcecommon.ObservedControls{}, err
		}
		if parseErr := addRulesetControls(&controls, rules, rulesetSource); parseErr != nil {
			return sourcecommon.ObservedControls{}, parseErr
		}

		actors, err := rulesetBypassActors(ruleset, rulesetSource)
		if err != nil {
			return sourcecommon.ObservedControls{}, err
		}
		controls.BypassActors = append(controls.BypassActors, actors...)
	}

	controls.EvidenceComplete = true
	if err := controls.Validate(); err != nil {
		return sourcecommon.ObservedControls{}, err
	}
	return controls, nil
}

func addRulesetControls(controls *sourcecommon.ObservedControls, rules []Object, source string) error {
	for i, rule := range rules {
		ruleSource := fmt.Sprintf("%s.rules[%d]", source, i)
		ruleType, parseErr := requiredString(rule, "type", ruleSource)
		if parseErr != nil {
			return parseErr
		}

		switch ruleType {
		case "required_linear_history":
			controls.LinearHistory = true
		case "non_fast_forward":
			controls.RestrictsForcePush = true
		case "pull_request":
			if err := addPullRequestControls(controls, rule, ruleSource); err != nil {
				return err
			}
		}
	}
	return nil
}

func addPullRequestControls(controls *sourcecommon.ObservedControls, rule Object, source string) error {
	parameters, err := requiredObject(rule["parameters"], source+".parameters")
	if err != nil {
		return err
	}
	approvals, err := requiredInt(parameters, "required_approving_review_count", source+".parameters")
	if err != nil {
		return err
	}
	if approvals > controls.RequiredApprovals {
		controls.RequiredApprovals = approvals
	}
	codeowner, err := optionalBool(parameters, "require_code_owner_review", source+".parameters")
	if err != nil {
		return err
	}
	staleApprovals, err := optionalBool(parameters, "dismiss_stale_reviews_on_push", source+".parameters")
	if err != nil {
		return err
	}
	controls.RequiresCodeownerReview = controls.RequiresCodeownerReview || codeowner
	controls.DismissStaleApprovals = controls.DismissStaleApprovals || staleApprovals
	return nil
}

func objectArray(value any, field string) ([]Object, error) {
	if value == nil {
		return nil, fmt.Errorf("%s is missing", field)
	}
	switch items := value.(type) {
	case []Object:
		return items, nil
	case []any:
		objects := make([]Object, 0, len(items))
		for i, item := range items {
			object, ok := item.(map[string]any)
			if !ok {
				return nil, fmt.Errorf("%s[%d] must be an object, got %T", field, i, item)
			}
			objects = append(objects, object)
		}
		return objects, nil
	default:
		return nil, fmt.Errorf("%s must be an array, got %T", field, value)
	}
}

func requiredObject(value any, field string) (Object, error) {
	if value == nil {
		return nil, fmt.Errorf("%s is missing", field)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("%s must be an object, got %T", field, value)
	}
	return object, nil
}

func requiredString(object Object, key, field string) (string, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return "", fmt.Errorf("%s.%s is missing", field, key)
	}
	text, ok := value.(string)
	if !ok || text == "" {
		return "", fmt.Errorf("%s.%s must be a non-empty string", field, key)
	}
	return text, nil
}

func requiredInt(object Object, key, field string) (int, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return 0, fmt.Errorf("%s.%s is missing", field, key)
	}
	number, ok := integer(value)
	if !ok || number < 0 || int64(int(number)) != number {
		return 0, fmt.Errorf("%s.%s must be a non-negative integer, got %v", field, key, value)
	}
	return int(number), nil
}

func optionalBool(object Object, key, field string) (bool, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return false, nil
	}
	flag, ok := value.(bool)
	if !ok {
		return false, fmt.Errorf("%s.%s must be a boolean, got %T", field, key, value)
	}
	return flag, nil
}

func rulesetBypassActors(ruleset Object, field string) ([]sourcecommon.BypassActor, error) {
	value, ok := ruleset["bypass_actors"]
	if !ok || value == nil {
		return []sourcecommon.BypassActor{}, nil
	}
	items, err := objectArray(value, field+".bypass_actors")
	if err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return []sourcecommon.BypassActor{}, nil
	}
	rulesetID, err := requiredInt(ruleset, "id", field)
	if err != nil {
		return nil, err
	}

	actors := make([]sourcecommon.BypassActor, 0, len(items))
	for i, item := range items {
		actorSource := fmt.Sprintf("%s.bypass_actors[%d]", field, i)
		actorType, err := requiredString(item, "actor_type", actorSource)
		if err != nil {
			return nil, err
		}
		actorID, err := requiredIdentifier(item, "actor_id", actorSource)
		if err != nil {
			return nil, err
		}
		mode, err := requiredString(item, "bypass_mode", actorSource)
		if err != nil {
			return nil, err
		}
		actors = append(actors, sourcecommon.BypassActor{
			ActorType:    actorType,
			ActorID:      actorID,
			BypassModes:  []string{mode},
			BypassScopes: []string{"ruleset:" + strconv.Itoa(rulesetID)},
		})
	}
	return actors, nil
}

func requiredIdentifier(object Object, key, field string) (string, error) {
	value, ok := object[key]
	if !ok || value == nil {
		return "", fmt.Errorf("%s.%s is missing", field, key)
	}
	switch identifier := value.(type) {
	case string:
		if identifier != "" {
			return identifier, nil
		}
	case json.Number:
		if _, err := strconv.ParseInt(identifier.String(), 10, 64); err == nil {
			return identifier.String(), nil
		}
	case int:
		return strconv.Itoa(identifier), nil
	case int64:
		return strconv.FormatInt(identifier, 10), nil
	}
	return "", fmt.Errorf("%s.%s must be a non-empty string or integer, got %T", field, key, value)
}

func integer(value any) (int64, bool) {
	switch number := value.(type) {
	case json.Number:
		parsed, err := number.Int64()
		return parsed, err == nil
	case int:
		return int64(number), true
	case int64:
		return number, true
	case float64:
		if number != math.Trunc(number) || number > math.MaxInt64 || number < math.MinInt64 {
			return 0, false
		}
		return int64(number), true
	default:
		return 0, false
	}
}
