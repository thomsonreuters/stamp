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
	"net/url"

	"github.com/thomsonreuters/stamp/pkg/core"
	pkgerrors "github.com/thomsonreuters/stamp/pkg/errors"
)

// ValidateConfig validates the attestor configuration against its schema and
// business rules.
func (a *Attestor) ValidateConfig(config core.Config) error {
	if err := config.Validate(a.ConfigSchema()); err != nil {
		return err
	}

	a.parseConfig(config)
	validator := pkgerrors.NewValidatorFor(id)
	if !repositoryPattern.MatchString(a.config.Repository) {
		validator.AddError(configRepository, "must be in owner/name form")
	}
	if a.config.PullRequest <= 0 {
		validator.AddError(configPullRequest, "must be a positive integer")
	}
	if parsed, err := url.Parse(a.config.APIURL); err != nil ||
		parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil {
		validator.AddError(configAPIURL, "must be an https URL without credentials")
	}
	if !envNamePattern.MatchString(a.config.TokenEnv) {
		validator.AddError(configTokenEnv, "must be a valid environment variable name")
	}
	if a.config.PredecessorStatement == "" {
		validator.AddError(configPredecessorStatement, "must name a statement file")
	}
	if a.config.LandingKind != string(landingKindPromotion) &&
		a.config.LandingKind != string(landingKindIntegration) {
		validator.AddError(configLandingKind, "must be promotion or integration")
	}
	if validator.HasErrors() {
		return validator
	}
	return nil
}
