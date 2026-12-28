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
	"github.com/thomsonreuters/stamp/pkg/errors"
	"github.com/thomsonreuters/stamp/pkg/operations"
	plugincobra "github.com/thomsonreuters/stamp/plugins/cobra"
)

var storePutCmd = &cobra.Command{
	Use:   "put <bundle-file>...",
	Short: "Store signed attestation bundles under their subject digests",
	Long: `Store Sigstore attestation bundles (.sigstore.json). Each bundle is stored
exactly as given, under the digest of every subject its statement names, so a
bundle about both a commit and an image can be found under either.

Storing the same bundle again changes nothing. A write to several subject
prefixes is not atomic, but every write is idempotent: run the command again
to repair a partial one.

Pass - to read one bundle from standard input.

The bundle's signature is not verified here: a store is not a trust anchor,
and whoever reads a bundle back verifies it.

S3 uses the default AWS credential chain. There are no credential flags.`,
	Example: `  # A directory store
  stamp store put --dir ./store bundle.sigstore.json

  # S3, using the credentials the AWS chain finds
  stamp store put --bucket my-attestations --region us-east-1 bundle.sigstore.json

  # Write only under gitCommit/, for a role that may write nothing else
  stamp store put --bucket my-attestations --algorithm gitCommit bundle.sigstore.json

  # From a pipeline
  stamp run --attestor git --signer key --private-key key.pem --quiet |
      stamp store put --dir ./store -

  # An S3-compatible store such as MinIO
  stamp store put --bucket attestations --endpoint http://localhost:9000 \
      --path-style --insecure bundle.sigstore.json`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 0 {
			return errors.NewUsageError("at least one bundle file required",
				"Example: stamp store put --dir ./store bundle.sigstore.json")
		}

		op := operations.NewStorePutOp(rootConfig, rootLogger, rootOutput)
		if err := op.Validate(args); err != nil {
			return err
		}
		return op.Execute(cmd.Context(), args)
	},
}

func init() {
	_ = plugincobra.ApplyFlagGroup(storePutCmd, flags.StoreLocationFlags)
	_ = plugincobra.ApplyFlagGroup(storePutCmd, flags.StoreTimeoutFlags)
	_ = plugincobra.ApplyFlagGroup(storePutCmd, flags.StorePutFlags)

	storeCmd.AddCommand(storePutCmd)
}
