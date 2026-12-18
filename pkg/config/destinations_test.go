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

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func workflowWith(destinations ...Destination) Workflow {
	return Workflow{
		Name:         "wf",
		Attestors:    []Attestor{{Name: "git", Type: "git"}},
		Destinations: destinations,
	}
}

func TestWorkflowValidate_Destinations(t *testing.T) {
	t.Run("none is valid", func(t *testing.T) {
		wf := workflowWith()
		require.NoError(t, wf.Validate())
	})

	t.Run("typed destinations are valid", func(t *testing.T) {
		wf := workflowWith(
			Destination{Type: "s3", Config: map[string]any{"bucket": "b"}},
			Destination{Name: "copy", Type: "file"},
		)
		require.NoError(t, wf.Validate())
	})

	t.Run("type is required", func(t *testing.T) {
		wf := workflowWith(Destination{Type: "s3"}, Destination{Name: "x"})

		err := wf.Validate()

		require.ErrorIs(t, err, ErrEmptyDestinationType)
		assert.Contains(t, err.Error(), "index 1")
	})

	t.Run("explicit names must be unique", func(t *testing.T) {
		wf := workflowWith(Destination{Name: "a", Type: "s3"}, Destination{Name: "a", Type: "file"})

		require.ErrorIs(t, wf.Validate(), ErrDuplicateDestination)
	})

	t.Run("unnamed destinations may repeat a type", func(t *testing.T) {
		wf := workflowWith(Destination{Type: "s3"}, Destination{Type: "s3"})

		require.NoError(t, wf.Validate())
	})
}
