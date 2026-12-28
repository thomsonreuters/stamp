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

package file

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/thomsonreuters/stamp/pkg/destination"
)

// Config holds the configuration for the file destination.
type Config struct {
	// Path is the output file path template
	Path string

	// Permissions is the file permissions in octal format (e.g., "0644")
	Permissions string

	// CreateDirs automatically creates parent directories
	CreateDirs bool

	// Overwrite allows overwriting existing files
	Overwrite bool

	// Compression type: "none", "gzip", "zstd"
	Compression string

	// Pretty enables pretty-printed JSON output
	Pretty bool

	// AtomicWrites uses temporary files for atomic writes
	AtomicWrites bool

	// Format is the output format: "json", "yaml", "yaml-stream"
	Format string

	// Aggregate writes all attestations to a single file
	Aggregate bool

	// Metadata contains custom metadata for template expansion
	Metadata map[string]string
}

// DefaultConfig returns the default file destination configuration.
func DefaultConfig() *Config {
	return &Config{
		Path:         "./attestations/${attestor}/${id}.sigstore.json",
		Permissions:  "0644",
		CreateDirs:   true,
		Overwrite:    false,
		Compression:  "none",
		Pretty:       false,
		AtomicWrites: true,
		Format:       "json",
		Aggregate:    false,
		Metadata:     nil,
	}
}

// Validate checks if the configuration is valid.
func (c *Config) Validate() error {
	if c.Path == "" {
		return errors.New("path is required")
	}

	// Validate permissions format
	if c.Permissions != "" {
		if _, err := c.GetFileMode(); err != nil {
			return fmt.Errorf("invalid permissions format: %w", err)
		}
	}

	// Validate compression
	switch c.Compression {
	case "", "none", "gzip", "zstd":
		// Valid
	default:
		return fmt.Errorf("invalid compression type: %s (valid: none, gzip, zstd)", c.Compression)
	}

	// Validate format
	switch c.Format {
	case "", "json", "yaml", "yaml-stream":
		// Valid
	default:
		return fmt.Errorf("invalid format: %s (valid: json, yaml, yaml-stream)", c.Format)
	}

	// Validate aggregate mode constraints
	if c.Aggregate {
		if err := destination.ValidateTemplateForWriteMode(c.Path, true); err != nil {
			return fmt.Errorf("aggregate mode: %w", err)
		}
	}

	return nil
}

// GetFileMode parses the permissions string and returns the file mode.
func (c *Config) GetFileMode() (os.FileMode, error) {
	if c.Permissions == "" {
		return 0644, nil
	}

	// Remove leading "0" if present for octal parsing
	permStr := c.Permissions
	if strings.HasPrefix(permStr, "0") && len(permStr) > 1 {
		permStr = permStr[1:]
	}

	perm, err := strconv.ParseUint(permStr, 8, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid permission string %q: %w", c.Permissions, err)
	}

	return os.FileMode(perm), nil
}

// ResolvePath resolves template variables in the path.
func (c *Config) ResolvePath(attestation *destination.Attestation, workflowName string) string {
	path := destination.ResolveTemplate(c.Path, attestation, workflowName)
	path = destination.ExpandMetadata(path, c.Metadata)
	return path
}

// knownKeys lists every setting the file destination accepts.
var knownKeys = []string{
	"path", "permissions", "create_dirs", "overwrite", "compression",
	"pretty", "atomic_writes", "format", "aggregate", "metadata",
}

// configFromMap converts a configuration map to a Config. A setting the
// destination does not have, or one of the wrong type, is an error: ignoring it
// would write the attestation somewhere the user did not ask for, for example
// to the default path when "path" is misspelled.
func configFromMap(configMap map[string]any) (*Config, error) {
	if err := rejectUnknownKeys(configMap); err != nil {
		return nil, err
	}

	config := DefaultConfig()
	for _, field := range []struct {
		key string
		dst *string
	}{
		{"path", &config.Path},
		{"permissions", &config.Permissions},
		{"compression", &config.Compression},
		{"format", &config.Format},
	} {
		if err := setValue(configMap, field.key, field.dst); err != nil {
			return nil, err
		}
	}
	for _, field := range []struct {
		key string
		dst *bool
	}{
		{"create_dirs", &config.CreateDirs},
		{"overwrite", &config.Overwrite},
		{"pretty", &config.Pretty},
		{"atomic_writes", &config.AtomicWrites},
		{"aggregate", &config.Aggregate},
	} {
		if err := setValue(configMap, field.key, field.dst); err != nil {
			return nil, err
		}
	}

	if raw, ok := configMap["metadata"]; ok && raw != nil {
		if _, isMap := raw.(map[string]any); !isMap {
			return nil, fmt.Errorf("metadata must be a map, got %T", raw)
		}
	}
	config.Metadata = destination.ParseMetadataConfig(configMap)

	return config, nil
}

// setValue copies m[key] to dst when it is present, and fails if its type is wrong.
func setValue[T any](m map[string]any, key string, dst *T) error {
	raw, ok := m[key]
	if !ok || raw == nil {
		return nil
	}
	value, ok := raw.(T)
	if !ok {
		var want T
		return fmt.Errorf("%s must be %T, got %T", key, want, raw)
	}
	*dst = value
	return nil
}

// rejectUnknownKeys fails on a setting the file destination does not have.
func rejectUnknownKeys(m map[string]any) error {
	var unknown []string
	for key := range m {
		if !slices.Contains(knownKeys, key) {
			unknown = append(unknown, key)
		}
	}
	if len(unknown) == 0 {
		return nil
	}
	slices.Sort(unknown)
	return fmt.Errorf("unknown setting %s (valid: %s)", strings.Join(unknown, ", "), strings.Join(knownKeys, ", "))
}
