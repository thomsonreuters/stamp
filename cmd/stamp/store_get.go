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

package stamp

import (
	"github.com/spf13/cobra"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/operations"
	plugincobra "github.com/thomsonreuters/stamp/plugins/cobra"
)

var storeGetCmd = &cobra.Command{
	Use:   "get --subject <algorithm>:<value>",
	Short: "Look up the attestation bundles stored under a subject digest",
	Long: `Find every bundle stored under one or more subject digests. A subject is
algorithm:value, where the algorithm is sha256, gitCommit or gitTree and the
value is lowercase hex.

A digest with nothing stored under it is reported, not an error. Any other
failure is an error, and so is a digest that holds more than the read limit
allows (--max-objects, --max-object-size): a partial answer could hide real
evidence behind junk.

Each bundle is checked against the digest in its stored name, and one that does
not match is ignored and counted. That shows it was stored intact, not that it
is trustworthy: verify a bundle with 'stamp verify' before relying on it.

By default the result is JSON on standard output, with each bundle inline;
use --quiet to print only that JSON. JSON does not keep a bundle's original
whitespace. --output-dir writes each bundle byte for byte instead, which is what
to use before verifying.

S3 uses the default AWS credential chain. There are no credential flags.`,
	Example: `  # Everything stored for a commit, from a directory store
  stamp store get --dir ./store --subject gitCommit:4b7d0e1f2a3c5d6e7f8091a2b3c4d5e6f708192a

  # From S3, written to files that 'stamp verify' can read
  stamp store get --bucket my-attestations \
      --subject gitCommit:4b7d0e1f2a3c5d6e7f8091a2b3c4d5e6f708192a \
      --output-dir ./evidence

  # An image digest and the commit it was built from
  stamp store get --dir ./store \
      --subject sha256:a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8 \
      --subject gitCommit:4b7d0e1f2a3c5d6e7f8091a2b3c4d5e6f708192a`,
	Args: cobra.NoArgs,
	RunE: func(cmd *cobra.Command, _ []string) error {
		op := operations.NewStoreGetOp(rootConfig, rootLogger, rootOutput)
		if err := op.Validate(); err != nil {
			return err
		}
		return op.Execute(cmd.Context())
	},
}

func init() {
	_ = plugincobra.ApplyFlagGroup(storeGetCmd, flags.StoreLocationFlags)
	_ = plugincobra.ApplyFlagGroup(storeGetCmd, flags.StoreTimeoutFlags)
	_ = plugincobra.ApplyFlagGroup(storeGetCmd, flags.StoreGetFlags)

	storeCmd.AddCommand(storeGetCmd)
}
