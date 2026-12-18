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

package operations

import (
	"bytes"
	"strings"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/logger"
	"github.com/thomsonreuters/stamp/pkg/output"
)

// brokenWorkflows fail before any attestor runs: the first has a destination
// with no bucket, the second an output mode that does not exist, the third is fine.
const brokenWorkflows = `
workflows:
  - name: no-bucket
    destinations:
      - type: s3
        config: {region: us-east-1}
    attestors:
      - {name: source, type: git}
  - name: bad-mode
    output_mode: bogus
    attestors:
      - {name: source, type: git}
  - name: also-no-bucket
    destinations:
      - type: s3
        config: {prefix: x}
    attestors:
      - {name: source, type: git}
`

// runWorkflows runs the named workflows and returns the error and what the
// user would have seen.
func runWorkflows(t *testing.T, continueOnError bool, names ...string) (string, error) {
	t.Helper()

	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader(brokenWorkflows)))
	v.Set(flags.RunContinueOnError, continueOnError)

	shown := &bytes.Buffer{}
	out := output.New(output.WithWriter(shown), output.WithErrorWriter(shown), output.WithNoColor(true))
	op := NewRunOp(config.NewConfiguration(v), logger.NewNoop(), out)

	err := op.executeWorkflowsSequential(t.Context(), names)
	return shown.String(), err
}

func TestRun_FailFastReportsWhyTheWorkflowFailed(t *testing.T) {
	_, err := runWorkflows(t, false, "no-bucket", "also-no-bucket")

	require.Error(t, err)
	assert.Contains(t, err.Error(), `workflow "no-bucket" failed`)
	assert.Contains(t, err.Error(), "fail-fast")
	assert.Contains(t, err.Error(), "bucket is required", "the cause is part of the error, not lost")
	assert.NotContains(t, err.Error(), "also-no-bucket", "it stops at the first failure")
}

func TestRun_AFailureBeforeAnyAttestorRunsStillExplainsItself(t *testing.T) {
	// An invalid output_mode is rejected while the workflow loads, before its
	// destinations or attestors. It used to be reported as a bare failure.
	_, err := runWorkflows(t, false, "bad-mode")

	require.Error(t, err)
	assert.Contains(t, err.Error(), "bogus", "the invalid value is named")
	assert.Contains(t, err.Error(), "bad-mode")
}

func TestRun_ContinueOnErrorReportsEachFailureAsItHappens(t *testing.T) {
	shown, err := runWorkflows(t, true, "no-bucket", "bad-mode", "also-no-bucket")

	require.Error(t, err, "the run still fails overall")
	assert.Contains(t, err.Error(), "all workflows failed")
	for _, want := range []string{
		"Workflow no-bucket failed",
		"Workflow bad-mode failed",
		"Workflow also-no-bucket failed",
		"bucket is required",
		"bogus",
	} {
		assert.Contains(t, shown, want, "the user is told what went wrong in each workflow")
	}
	assert.Equal(t, 2, strings.Count(shown, "bucket is required"), "once per workflow that had the problem")
}

func TestRun_ASuccessfulWorkflowIsNotReportedAsAFailure(t *testing.T) {
	v := viper.New()
	v.SetConfigType("yaml")
	require.NoError(t, v.ReadConfig(strings.NewReader("workflows: []\n")))
	shown := &bytes.Buffer{}
	out := output.New(output.WithWriter(shown), output.WithErrorWriter(shown), output.WithNoColor(true))

	err := NewRunOp(config.NewConfiguration(v), logger.NewNoop(), out).executeWorkflowsSequential(t.Context(), nil)

	require.NoError(t, err)
	assert.NotContains(t, shown.String(), "failed")
}
