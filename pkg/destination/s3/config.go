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

package s3

import (
	"errors"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/thomsonreuters/stamp/pkg/store"
)

// Configuration keys.
const (
	keyBucket        = "bucket"
	keyRegion        = "region"
	keyPrefix        = "prefix"
	keyEndpoint      = "endpoint"
	keyPathStyle     = "path_style"
	keyMaxObjectSize = "max_object_size"
	keyTimeout       = "timeout"
)

// Config holds the settings of the s3 destination. There are no credential
// settings: the destination uses the default AWS credential chain.
type Config struct {
	// Bucket is the bucket attestations are written to. Required.
	Bucket string

	// Region is the bucket's region. Empty falls back to the AWS default chain.
	Region string

	// Prefix is an optional key prefix inside the bucket.
	Prefix string

	// Endpoint overrides the S3 endpoint, for S3-compatible stores such as MinIO.
	Endpoint string

	// PathStyle selects path-style addressing, which most S3-compatible stores need.
	PathStyle bool

	// MaxObjectSize is the largest bundle, in bytes, the destination will write.
	MaxObjectSize int64

	// Timeout bounds one write, retries inside the store included.
	Timeout time.Duration
}

// DefaultConfig returns the default configuration.
func DefaultConfig() *Config {
	return &Config{
		MaxObjectSize: store.DefaultMaxObjectSize,
		Timeout:       store.DefaultS3Timeout,
	}
}

// Validate checks the configuration.
func (c *Config) Validate() error {
	if c.Bucket == "" {
		return errors.New("bucket is required")
	}
	if strings.ContainsAny(c.Bucket, "/ \t\n") {
		return fmt.Errorf("bucket %q must be a bucket name, not a path or URL", c.Bucket)
	}
	if err := store.ValidatePrefix(c.Prefix); err != nil {
		return fmt.Errorf("prefix: %w", err)
	}
	if c.Endpoint != "" {
		u, err := url.Parse(c.Endpoint)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return fmt.Errorf("endpoint %q must be an http or https URL", c.Endpoint)
		}
	}
	if c.MaxObjectSize <= 0 {
		return fmt.Errorf("max_object_size must be positive, got %d", c.MaxObjectSize)
	}
	if c.Timeout <= 0 {
		return fmt.Errorf("timeout must be positive, got %s", c.Timeout)
	}
	return nil
}

// storeConfig converts the configuration to the store's.
func (c *Config) storeConfig(observer store.Observer) store.S3Config {
	return store.S3Config{
		Bucket:       c.Bucket,
		Region:       c.Region,
		Prefix:       c.Prefix,
		Endpoint:     c.Endpoint,
		UsePathStyle: c.PathStyle,
		Limits:       store.Limits{MaxObjectSize: c.MaxObjectSize},
		Timeout:      c.Timeout,
		Observer:     observer,
	}
}

// configFromMap converts a configuration map, as read from a workflow file or
// flags, to a Config. A key with the wrong type is an error: silently ignoring
// it would write to a bucket the user did not choose.
func configFromMap(m map[string]any) (*Config, error) {
	cfg := DefaultConfig()
	var err error

	if cfg.Bucket, err = stringValue(m, keyBucket, cfg.Bucket); err != nil {
		return nil, err
	}
	if cfg.Region, err = stringValue(m, keyRegion, cfg.Region); err != nil {
		return nil, err
	}
	if cfg.Prefix, err = stringValue(m, keyPrefix, cfg.Prefix); err != nil {
		return nil, err
	}
	if cfg.Endpoint, err = stringValue(m, keyEndpoint, cfg.Endpoint); err != nil {
		return nil, err
	}
	if cfg.PathStyle, err = boolValue(m, keyPathStyle, cfg.PathStyle); err != nil {
		return nil, err
	}
	if cfg.MaxObjectSize, err = intValue(m, keyMaxObjectSize, cfg.MaxObjectSize); err != nil {
		return nil, err
	}
	if cfg.Timeout, err = durationValue(m, keyTimeout, cfg.Timeout); err != nil {
		return nil, err
	}
	return cfg, nil
}

func stringValue(m map[string]any, key, fallback string) (string, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return fallback, nil
	}
	s, ok := raw.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string, got %T", key, raw)
	}
	return strings.TrimSpace(s), nil
}

func boolValue(m map[string]any, key string, fallback bool) (bool, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return fallback, nil
	}
	switch v := raw.(type) {
	case bool:
		return v, nil
	case string:
		b, err := strconv.ParseBool(strings.TrimSpace(v))
		if err != nil {
			return false, fmt.Errorf("%s must be true or false, got %q", key, v)
		}
		return b, nil
	default:
		return false, fmt.Errorf("%s must be a boolean, got %T", key, raw)
	}
}

// intValue accepts the integer shapes YAML, JSON and flags produce.
func intValue(m map[string]any, key string, fallback int64) (int64, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return fallback, nil
	}
	switch v := raw.(type) {
	case int:
		return int64(v), nil
	case int32:
		return int64(v), nil
	case int64:
		return v, nil
	case uint:
		if uint64(v) > math.MaxInt64 {
			return 0, fmt.Errorf("%s is too large", key)
		}
		return int64(v), nil
	case float64:
		if v != math.Trunc(v) || math.Abs(v) > 1<<53 {
			return 0, fmt.Errorf("%s must be a whole number, got %v", key, v)
		}
		return int64(v), nil
	case string:
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil {
			return 0, fmt.Errorf("%s must be a whole number, got %q", key, v)
		}
		return n, nil
	default:
		return 0, fmt.Errorf("%s must be a whole number, got %T", key, raw)
	}
}

// durationValue accepts a Go duration string such as "30s", or a time.Duration.
func durationValue(m map[string]any, key string, fallback time.Duration) (time.Duration, error) {
	raw, ok := m[key]
	if !ok || raw == nil {
		return fallback, nil
	}
	switch v := raw.(type) {
	case time.Duration:
		return v, nil
	case string:
		d, err := time.ParseDuration(strings.TrimSpace(v))
		if err != nil {
			return 0, fmt.Errorf("%s must be a duration such as 30s, got %q", key, v)
		}
		return d, nil
	default:
		return 0, fmt.Errorf("%s must be a duration such as 30s, got %T", key, raw)
	}
}
