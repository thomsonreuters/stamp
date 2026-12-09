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

// Package pipeline provides the core pipeline execution infrastructure for attestation generation.
// It implements a hierarchical pipeline system: WorkflowPipeline → AttestorPipeline.
package pipeline

import (
	"context"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/destination"
	_ "github.com/thomsonreuters/stamp/pkg/destination/file" // Register file destination
	pkgerrors "github.com/thomsonreuters/stamp/pkg/errors"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/output"
	"github.com/thomsonreuters/stamp/pkg/signing/sigstore"
	"github.com/thomsonreuters/stamp/pkg/types"
)

// BasePipeline provides common infrastructure for all pipeline implementations.
// It handles configuration management and shared resource creation with caching.
type BasePipeline struct {
	config         config.ConfigurationIface
	sigstoreSigner *sigstore.Signer
	sigstoreOpts   *sigstore.Options
	sigstoreLoaded bool
	destManager    *destination.Manager
	metrics        *Metrics
	logger         logger.Logger
	output         output.OutputIface
}

// GetSigstoreSigner returns the cached sigstore signer instance (safe for reuse
// across many SignBundle calls).
func (p *BasePipeline) GetSigstoreSigner() *sigstore.Signer {
	if p.sigstoreSigner == nil {
		p.sigstoreSigner = sigstore.NewSigner(p.logger)
	}
	return p.sigstoreSigner
}

// GetSigstoreOptions returns a cached sigstore.Options built from configuration,
// or (nil, nil) if signing is not configured.
func (p *BasePipeline) GetSigstoreOptions(ctx context.Context) (*sigstore.Options, error) {
	if p.sigstoreLoaded {
		return p.sigstoreOpts, nil
	}

	backend := p.config.GetString(flags.Signer)
	if backend == "" {
		p.sigstoreLoaded = true
		return nil, nil //nolint:nilnil // Valid: nil options with nil error indicates signing is not configured
	}
	if backend != types.SignerKey.String() && backend != types.SignerFulcio.String() {
		return nil, ErrUnsupportedSigningBackend
	}

	opts, err := sigstore.BuildOptionsFromConfig(ctx, p.config, p.logger)
	if err != nil {
		return nil, err
	}
	p.sigstoreOpts = &opts
	p.sigstoreLoaded = true
	return p.sigstoreOpts, nil
}

// HasWorkflowContext returns whether this pipeline is executing within a workflow.
func (p *BasePipeline) HasWorkflowContext() bool {
	return false
}

// GetMetrics returns current execution metrics.
func (p *BasePipeline) GetMetrics() *Metrics {
	return p.metrics
}

// fileDestinationType is the destination --persist writes to unless told otherwise.
const fileDestinationType = "file"

// destinationSpec describes one destination to build.
type destinationSpec struct {
	name   string
	typ    string
	config map[string]any
}

// GetDestinationManager returns a cached destination manager or creates one if --persist is enabled.
// Returns nil if persist mode is not enabled.
func (p *BasePipeline) GetDestinationManager() (*destination.Manager, error) {
	if err := p.checkDestinationSettingsHavePersist(); err != nil {
		return nil, err
	}

	if p.destManager != nil {
		return p.destManager, nil
	}

	if !p.config.GetBool(flags.RunPersist) {
		return nil, nil //nolint:nilnil // Valid: nil manager indicates persist is not enabled
	}

	spec, err := p.persistSpec()
	if err != nil {
		return nil, err
	}

	manager, err := newDestinationManager([]destinationSpec{spec}, p.logger)
	if err != nil {
		return nil, err
	}

	p.destManager = manager
	return manager, nil
}

// checkDestinationSettingsHavePersist rejects the persist-only settings when
// persist is switched off: --destination, --destination-set, --template and
// --force. The flag constraints only ask whether --persist was given, so
// --persist=false would pass them and the settings would be dropped without a
// word, leaving the user to believe the attestation was saved.
func (p *BasePipeline) checkDestinationSettingsHavePersist() error {
	if p.config.GetBool(flags.RunPersist) {
		return nil
	}

	var given []string
	if p.config.GetString(flags.RunDestination) != "" {
		given = append(given, "--destination")
	}
	if len(p.config.GetStringSlice(flags.RunDestinationSet)) > 0 {
		given = append(given, "--destination-set")
	}
	if p.config.GetString(flags.RunTemplate) != "" {
		given = append(given, "--template")
	}
	if p.config.GetBool(flags.RunForce) {
		given = append(given, "--force")
	}
	if len(given) == 0 {
		return nil
	}

	names := strings.Join(given, " and ")
	return pkgerrors.NewWithContext("pipeline", "persist_destination",
		fmt.Sprintf("%s given, but persist is off; nothing would be written. Use --persist, or remove %s", names, names))
}

// UseDestinations persists to the given destinations in place of the one
// --persist selects. It builds them now, so a bad destination fails before any
// attestor runs. With no destinations it does nothing.
func (p *BasePipeline) UseDestinations(destinations []config.Destination) error {
	if len(destinations) == 0 {
		return nil
	}

	// Reserve the names given explicitly first, so a default such as "s3" never
	// takes a name the user chose, whatever the order of the entries.
	used := make(map[string]bool, len(destinations))
	for _, dest := range destinations {
		if dest.Name != "" {
			used[dest.Name] = true
		}
	}

	specs := make([]destinationSpec, 0, len(destinations))
	for _, dest := range destinations {
		name := dest.Name
		if name == "" {
			name = uniqueName(dest.Type, used)
			used[name] = true
		}
		specs = append(specs, destinationSpec{name: name, typ: dest.Type, config: maps.Clone(dest.Config)})
	}

	manager, err := newDestinationManager(specs, p.logger)
	if err != nil {
		return err
	}
	p.destManager = manager
	return nil
}

// uniqueName returns base, or base-2, base-3 and so on, whichever is not used.
func uniqueName(base string, used map[string]bool) string {
	name := base
	for n := 2; used[name]; n++ {
		name = fmt.Sprintf("%s-%d", base, n)
	}
	return name
}

// persistSpec builds the destination --persist selects: a file unless
// --destination names another type.
func (p *BasePipeline) persistSpec() (destinationSpec, error) {
	typ := p.config.GetString(flags.RunDestination)
	if typ == "" {
		typ = fileDestinationType
	}
	settings := p.config.GetStringSlice(flags.RunDestinationSet)
	template := p.config.GetString(flags.RunTemplate)
	force := p.config.GetBool(flags.RunForce)

	if typ != fileDestinationType {
		if template != "" || force {
			return destinationSpec{}, pkgerrors.NewWithContext("pipeline", "persist_destination",
				fmt.Sprintf("--template and --force apply only to the file destination, not %q; use --destination-set", typ))
		}
		cfg, err := ParseDestinationSettings(settings)
		if err != nil {
			return destinationSpec{}, err
		}
		return destinationSpec{name: "persist-" + typ, typ: typ, config: cfg}, nil
	}

	if len(settings) > 0 {
		return destinationSpec{}, pkgerrors.NewWithContext("pipeline", "persist_destination",
			"--destination-set does not apply to the file destination; use --template and --force")
	}
	if template == "" {
		template = "./attestations/${attestor}/${id}.sigstore.json"
	}
	return destinationSpec{
		name: "persist-file",
		typ:  fileDestinationType,
		config: map[string]any{
			"path":          template,
			"pretty":        true,
			"create_dirs":   true,
			"overwrite":     force,
			"atomic_writes": true,
		},
	}, nil
}

// ParseDestinationSettings turns --destination-set key=value pairs into a
// destination configuration. Values stay strings: a destination converts them
// to the type it needs, which keeps a bucket named "123456" a string.
func ParseDestinationSettings(pairs []string) (map[string]any, error) {
	settings := make(map[string]any, len(pairs))
	for _, pair := range pairs {
		key, value, found := strings.Cut(pair, "=")
		key = strings.TrimSpace(key)
		if !found || key == "" {
			return nil, pkgerrors.NewWithContext("pipeline", "parse_destination_set",
				fmt.Sprintf("invalid --destination-set %q: expected key=value", pair))
		}
		value = strings.TrimSpace(value)
		if previous, seen := settings[key]; seen && previous != value {
			// The values are left out of the message: a setting may be sensitive.
			return nil, pkgerrors.NewWithContext("pipeline", "parse_destination_set",
				fmt.Sprintf("--destination-set gives %q more than once with different values", key))
		}
		settings[key] = value
	}
	return settings, nil
}

// newDestinationManager builds, validates and configures each destination.
func newDestinationManager(specs []destinationSpec, log logger.Logger) (*destination.Manager, error) {
	manager := destination.NewManager(nil, log)

	for _, spec := range specs {
		dest, err := destination.Get(spec.typ)
		if err != nil {
			return nil, fmt.Errorf("destination %q: %w (available: %s)",
				spec.name, err, strings.Join(destination.List(), ", "))
		}
		if err := dest.ValidateConfig(spec.config); err != nil {
			return nil, fmt.Errorf("destination %q (%s): %w", spec.name, spec.typ, err)
		}
		if err := dest.Configure(spec.config); err != nil {
			return nil, fmt.Errorf("failed to configure destination %q (%s): %w", spec.name, spec.typ, err)
		}
		if err := manager.Add(spec.name, dest); err != nil {
			return nil, fmt.Errorf("failed to add destination %q: %w", spec.name, err)
		}
	}

	return manager, nil
}

// RecordDestinationWriteDuration adds destination write duration to metrics.
func (p *BasePipeline) RecordDestinationWriteDuration(duration time.Duration) {
	p.metrics.DestinationDuration += duration
}

// GetFailurePolicy returns the configured failure handling policy (defaults to fail-fast).
func (p *BasePipeline) GetFailurePolicy() types.FailurePolicy {
	policy := p.config.GetString(flags.PipelineFailurePolicy)

	if policy == types.FailurePolicyContinue.String() {
		return types.FailurePolicyContinue
	}

	return types.FailurePolicyFailFast
}

// CreateConfigurationOverlay creates a configuration overlay with the given overrides.
func (p *BasePipeline) CreateConfigurationOverlay(overrides map[string]any) config.ConfigurationIface {
	if len(overrides) == 0 {
		return p.config
	}
	return config.New(p.config, overrides)
}

// RecordAttestorExecution records metrics for an attestor execution attempt.
func (p *BasePipeline) RecordAttestorExecution(success bool) {
	p.metrics.AttestorExecutions++
	if success {
		p.metrics.SuccessfulExecutions++
	} else {
		p.metrics.FailedExecutions++
	}
}

// RecordSigningDuration adds signing duration to metrics.
func (p *BasePipeline) RecordSigningDuration(duration time.Duration) {
	p.metrics.SigningDuration += duration
}

// FinalizeMetrics marks the pipeline execution as complete and returns the metrics.
func (p *BasePipeline) FinalizeMetrics() *Metrics {
	p.metrics.Finalize()
	return p.metrics
}

// NewBasePipeline creates a new base pipeline with the provided configuration.
func NewBasePipeline(cfg config.ConfigurationIface, logger logger.Logger, output output.OutputIface) *BasePipeline {
	return &BasePipeline{
		config:  cfg,
		logger:  logger,
		output:  output,
		metrics: NewMetrics(),
	}
}
