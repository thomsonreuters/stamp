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
)

var storeCmd = &cobra.Command{
	Use:   "store",
	Short: "Store and look up signed attestations by subject digest",
	Long: `Keep signed attestation bundles in a store and find them again by the digest
of the subject they describe.

A store is a directory (--dir) or an S3 bucket (--bucket). Both use the same
layout, so a synced directory and the bucket are interchangeable:

  [<prefix>/]<algorithm>/<value>/<bundle-digest>.sigstore.json

where <algorithm> is sha256, gitCommit or gitTree, <value> is lowercase hex,
and <bundle-digest> is the SHA-256 of the stored bytes.

A store is not a trust anchor. Bundles are kept exactly as signed, and whoever
reads one back verifies it with 'stamp verify'.`,
}

func init() {
	rootCmd.AddCommand(storeCmd)
}
