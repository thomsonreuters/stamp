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
	"errors"
	"regexp"
)

const (
	id          = "source-provenance"
	name        = "Source Provenance Attestor"
	description = "Generates a merge-pinned source-provenance attestation for a GitHub pull request"
)

const (
	configRepository           = "repository"
	configPullRequest          = "pull-request"
	configAPIURL               = "api-url"
	configTokenEnv             = "token-env"
	configPredecessorStatement = "predecessor-statement"
	configLandingKind          = "landing-kind"
)

const (
	defaultTokenEnv = "GITHUB_APP_INSTALLATION_TOKEN" //nolint:gosec // environment variable name, not a credential
)

var (
	repositoryPattern = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9._-]+$`)
	envNamePattern    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

var (
	ErrNotCollected       = errors.New("source-provenance: evidence has not been collected")
	ErrInvalidPredecessor = errors.New("source-provenance: invalid predecessor statement")
)
