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

// Package sourceprovenance generates source-provenance statements for merged
// GitHub pull requests. The caller must supply a predecessor statement whose
// signature and signer have already been verified; this package validates the
// statement's type, predicate, subject, and branch binding but does not verify
// its signature.
package sourceprovenance

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/invopop/jsonschema"
	"github.com/thomsonreuters/stamp/pkg/attestors/githubsource"
	"github.com/thomsonreuters/stamp/pkg/clients/github"
	"github.com/thomsonreuters/stamp/pkg/core"
	pkgerrors "github.com/thomsonreuters/stamp/pkg/errors"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/logger"
	sourcepredicate "github.com/thomsonreuters/stamp/pkg/predicates/source-provenance/v1"
)

func init() {
	_ = core.RegisterAttestor(func(log logger.Logger) core.Attestor {
		return &Attestor{logger: log.With("attestor_id", id), now: time.Now}
	})
}

// Config contains the parsed source-provenance attestor configuration.
type Config struct {
	Repository           string
	Owner                string
	Repo                 string
	PullRequest          int
	APIURL               string
	TokenEnv             string
	PredecessorStatement string
	LandingKind          string
}

// Attestor implements core.Attestor for GitHub source-provenance statements.
type Attestor struct {
	logger      logger.Logger
	config      Config
	now         func() time.Time
	client      github.RESTClientIface
	snapshot    *githubsource.Snapshot
	predecessor *verifiedPredecessor
	subjects    []intoto.Subject
}

func (a *Attestor) ID() string           { return id }
func (a *Attestor) PredicateURI() string { return sourcepredicate.PredicateURI }
func (a *Attestor) Name() string         { return name }
func (a *Attestor) Description() string  { return description }

// ConfigSchema returns the configuration schema defining the available options.
func (a *Attestor) ConfigSchema() []core.ConfigField {
	return []core.ConfigField{
		{
			Name:        configRepository,
			Type:        "string",
			Required:    true,
			Description: "GitHub repository in owner/name form",
			Example:     "acme/widget-svc",
		},
		{
			Name:        configPullRequest,
			Type:        "int",
			Required:    true,
			Description: "Number of the merged pull request",
			Example:     512,
		},
		{
			Name:        configAPIURL,
			Type:        "string",
			Default:     github.DefaultAPIURL,
			Description: "GitHub REST API base URL (https only); set for GitHub Enterprise Server",
			Example:     "https://github.example.com/api/v3",
		},
		{
			Name:        configTokenEnv,
			Type:        "string",
			Default:     defaultTokenEnv,
			Description: "Environment variable holding the GitHub App installation token",
			Example:     "GH_APP_TOKEN",
		},
		{
			Name:        configPredecessorStatement,
			Type:        "string",
			Required:    true,
			Description: "Path to a caller-verified source-onboarding or source-provenance statement",
			Example:     "./predecessor.intoto.json",
		},
		{
			Name:        configLandingKind,
			Type:        "string",
			Required:    true,
			Description: "Landing branch role: promotion or integration",
			Example:     string(landingKindIntegration),
		},
	}
}

func (a *Attestor) parseConfig(config core.Config) {
	a.config = Config{
		Repository:           strings.TrimSpace(config.GetString(configRepository, "")),
		PullRequest:          config.GetInt(configPullRequest, 0),
		APIURL:               strings.TrimRight(config.GetString(configAPIURL, github.DefaultAPIURL), "/"),
		TokenEnv:             config.GetString(configTokenEnv, defaultTokenEnv),
		PredecessorStatement: strings.TrimSpace(config.GetString(configPredecessorStatement, "")),
		LandingKind:          strings.TrimSpace(config.GetString(configLandingKind, "")),
	}
	if owner, repo, ok := strings.Cut(a.config.Repository, "/"); ok {
		a.config.Owner, a.config.Repo = owner, repo
	}
}

// PreAttest validates configuration, loads the caller-verified predecessor,
// and initializes the GitHub REST client.
func (a *Attestor) PreAttest(ctx context.Context, config core.Config) error {
	if err := a.ValidateConfig(config); err != nil {
		return err
	}
	a.snapshot = nil
	a.subjects = nil
	a.predecessor = nil
	predecessor, err := loadPredecessor(a.config.PredecessorStatement)
	if err != nil {
		return pkgerrors.WrapWithContext(err, id, "pre_attest", "failed to load predecessor statement")
	}
	a.predecessor = predecessor

	client, err := github.NewREST(ctx, github.RESTOptions{
		BaseURL: a.config.APIURL,
		Token:   os.Getenv(a.config.TokenEnv),
		Logger:  a.logger,
	})
	if err != nil {
		return pkgerrors.WrapWithContext(err, id, "pre_attest",
			"failed to initialize GitHub client from environment variable "+a.config.TokenEnv)
	}
	a.client = client
	if a.now == nil {
		a.now = time.Now
	}
	return nil
}

// Attest collects merge-pinned GitHub evidence for the configured pull request.
func (a *Attestor) Attest(ctx context.Context, _ core.Config) error {
	start := time.Now()
	a.snapshot = nil
	a.subjects = nil
	a.logger.InfoContext(ctx, "collecting source-provenance evidence",
		"repository", a.config.Repository, "pull_request", a.config.PullRequest)

	snapshot, err := githubsource.Collect(ctx, a.client, githubsource.Options{
		Owner:       a.config.Owner,
		Repository:  a.config.Repo,
		PullRequest: a.config.PullRequest,
		Now:         a.now,
		Logger:      a.logger,
	})
	if err != nil {
		return pkgerrors.WrapWithContext(err, id, "attest", "failed to collect GitHub source evidence")
	}
	a.snapshot = snapshot
	a.logger.InfoContext(ctx, "source-provenance evidence collected",
		"repository", a.config.Repository,
		"pull_request", a.config.PullRequest,
		"duration_ms", time.Since(start).Milliseconds())
	return nil
}

// PostAttest is a no-op for this read-only attestor.
func (a *Attestor) PostAttest(_ context.Context, _ core.Config) error {
	return nil
}

// GeneratePredicate builds the source-provenance predicate from the collected
// snapshot and the supplied verified predecessor.
func (a *Attestor) GeneratePredicate(_ core.Config) (any, error) {
	a.subjects = nil
	if a.snapshot == nil {
		return nil, pkgerrors.WrapWithContext(ErrNotCollected, id, "generate_predicate", "attest must run first")
	}
	if a.predecessor == nil {
		return nil, pkgerrors.WrapWithContext(ErrInvalidPredecessor, id, "generate_predicate",
			"predecessor statement was not loaded")
	}

	strategy, parents, err := deriveLanding(a.snapshot, landingKind(a.config.LandingKind))
	if err != nil {
		return nil, pkgerrors.WrapWithContext(err, id, "generate_predicate", "failed to derive landing")
	}
	err = validatePredecessorForSnapshot(a.predecessor, a.snapshot)
	if err != nil {
		return nil, pkgerrors.WrapWithContext(err, id, "generate_predicate", "predecessor does not match landing base")
	}

	controls := a.snapshot.ObservedControls
	predicate := sourcepredicate.Predicate{
		MergedRevision: sourcepredicate.MergedRevision{
			Ref:    "refs/heads/" + a.snapshot.BaseRef,
			Digest: map[string]string{"gitCommit": a.snapshot.LandedSHA},
		},
		MergeStrategy:             strategy,
		ReviewedParentRevisions:   parents,
		PullRequest:               a.snapshot.PullRequestURL,
		MergedBy:                  a.snapshot.MergedBy,
		MergedAt:                  a.snapshot.MergedAt,
		ActualApprovals:           a.snapshot.ActualApprovals,
		ClaimedTier:               a.predecessor.claimedTier,
		ClaimedRequiredApprovals:  a.predecessor.claimedRequiredApprovals,
		ObservedRequiredApprovals: a.snapshot.ObservedRequiredApprovals,
		ObservedControls:          controls,
	}
	statement, err := sourcepredicate.BuildStatement(predicate, repositoryURL(a.snapshot))
	if err != nil {
		return nil, pkgerrors.WrapWithContext(err, id, "generate_predicate", "failed to build source-provenance statement")
	}
	a.subjects = statement.Subject
	return predicate, nil
}

// Subjects returns the repository ref bound to the landed commit.
func (a *Attestor) Subjects(_ core.Config) []intoto.Subject {
	return a.subjects
}

// Schema returns the JSON schema for the source-provenance predicate.
func (a *Attestor) Schema() *jsonschema.Schema {
	return sourcepredicate.Schema()
}
