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

package flags

import (
	"time"

	plugincobra "github.com/thomsonreuters/stamp/plugins/cobra"
)

// StoreLocationFlags say where the attestation store is. Exactly one of --dir
// and --bucket is needed. They are shared by `stamp store put` and
// `stamp store get`.
//
// There are no credential flags: an S3 store uses the default AWS credential
// chain (environment, shared config, web identity, instance roles).
var StoreLocationFlags = plugincobra.FlagGroup{
	"dir": {
		Name:       "dir",
		ConfigPath: StoreDir,
		Type:       plugincobra.StringFlag,
		Default:    "",
		Help:       "Use a filesystem store rooted at this directory (exclusive with --bucket)",
		Constraints: &plugincobra.FlagConstraints{
			MutuallyExclusive: []string{"bucket"},
		},
	},
	"bucket": {
		Name:       "bucket",
		ConfigPath: StoreBucket,
		Type:       plugincobra.StringFlag,
		Default:    "",
		Help:       "Use an S3 store in this bucket, with the default AWS credential chain (exclusive with --dir)",
		Constraints: &plugincobra.FlagConstraints{
			MutuallyExclusive: []string{"dir"},
		},
	},
	"region": {
		Name:       "region",
		ConfigPath: StoreRegion,
		Type:       plugincobra.StringFlag,
		Default:    "",
		Help:       "Region of the S3 bucket; when empty the AWS default chain decides (requires --bucket)",
		Constraints: &plugincobra.FlagConstraints{
			Requires: []string{"bucket"},
		},
	},
	"prefix": {
		Name:       "prefix",
		ConfigPath: StorePrefix,
		Type:       plugincobra.StringFlag,
		Default:    "",
		Help:       "Key prefix inside the store, for sharing one bucket or directory",
	},
	"endpoint": {
		Name:       "endpoint",
		ConfigPath: StoreEndpoint,
		Type:       plugincobra.StringFlag,
		Default:    "",
		Help:       "S3 endpoint override for S3-compatible stores such as MinIO; http:// needs --insecure (requires --bucket)",
		Constraints: &plugincobra.FlagConstraints{
			Requires:    []string{"bucket"},
			RequiresTLS: true,
		},
	},
	"path-style": {
		Name:       "path-style",
		ConfigPath: StorePathStyle,
		Type:       plugincobra.BoolFlag,
		Default:    false,
		Help:       "Use path-style S3 addressing, which most S3-compatible stores need (requires --bucket)",
		Constraints: &plugincobra.FlagConstraints{
			Requires: []string{"bucket"},
		},
	},
	"no-hard-links": {
		Name:       "no-hard-links",
		ConfigPath: StoreNoHardLinks,
		Type:       plugincobra.BoolFlag,
		Default:    false,
		Help: "For a filesystem store on a filesystem that cannot hard-link (some network and FUSE mounts, FAT): " +
			"create objects directly. A crash mid-write can leave a truncated object (requires --dir)",
		Constraints: &plugincobra.FlagConstraints{
			Requires: []string{"dir"},
		},
	},
	"max-object-size": {
		Name:       "max-object-size",
		ConfigPath: StoreMaxObjectSize,
		Type:       plugincobra.IntFlag,
		Default:    0,
		Help:       "Largest bundle, in bytes, to read or write; 0 takes the default (5 MiB)",
		Constraints: &plugincobra.FlagConstraints{
			MinValue: new(0),
		},
	},
	"max-objects": {
		Name:       "max-objects",
		ConfigPath: StoreMaxObjects,
		Type:       plugincobra.IntFlag,
		Default:    0,
		Help:       "Most bundles one digest may hold before a read fails; 0 takes the default (1000)",
		Constraints: &plugincobra.FlagConstraints{
			MinValue: new(0),
		},
	},
}

// StoreTimeoutFlags carry the --timeout flag of the store commands. It writes
// settings.timeout, the same setting `stamp run` registers through
// ExecutionFlags, so it lives in a group of its own with no constraints. Were it
// in StoreLocationFlags, constraint validation would see that group as
// applicable to `stamp run` (it matches groups by config path) and enforce the
// store's constraints, such as TLS on a saved commands.store.endpoint, on runs
// that do not use a store.
var StoreTimeoutFlags = plugincobra.FlagGroup{
	"timeout": {
		Name:       "timeout",
		ConfigPath: Timeout,
		Type:       plugincobra.DurationFlag,
		Default:    30 * time.Second,
		Help:       "Time limit for one lookup or write on an S3 store, retries included; the same setting as settings.timeout",
	},
}

// StorePutFlags are specific to `stamp store put`.
var StorePutFlags = plugincobra.FlagGroup{
	"algorithm": {
		Name:       "algorithm",
		ConfigPath: StorePutAlgorithm,
		Type:       plugincobra.StringSliceFlag,
		Default:    []string{},
		Help: "Write only under these subject digest names (sha256, gitCommit, gitTree); default: every one the statement carries. " +
			"Set it to match the permissions of the role that writes",
	},
}

// StoreGetFlags are specific to `stamp store get`.
var StoreGetFlags = plugincobra.FlagGroup{
	"subject": {
		Name:       "subject",
		ShortName:  "s",
		ConfigPath: StoreGetSubject,
		Type:       plugincobra.StringArrayFlag,
		Default:    []string{},
		Help:       "Subject digest to look up, as algorithm:value, e.g. gitCommit:<sha> (repeatable)",
		Constraints: &plugincobra.FlagConstraints{
			Required: true,
		},
	},
	"output-dir": {
		Name:       "output-dir",
		ShortName:  "o",
		ConfigPath: StoreGetOutputDir,
		Type:       plugincobra.StringFlag,
		Default:    "",
		Help:       "Write each bundle to this directory as <bundle-digest>.sigstore.json, byte for byte (default: print the result as JSON with each bundle inline)",
	},
}
