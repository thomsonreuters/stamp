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

package v1

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestLandingMethod(t *testing.T) {
	tests := []struct {
		name    string
		parents int
		landed  string
		head    string
		title   string
		want    string
	}{
		{"merge", 2, "a", "b", "Merge pull request #7", LandingMethodMerge},
		{"merge wins over equal sha", 2, "a", "a", "x (#7)", LandingMethodMerge},
		{"merge wins with many parents", 3, "a", "b", "", LandingMethodMerge},
		{"rebase when landed equals head", 1, "a", "a", "anything", LandingMethodRebase},
		{"squash", 1, "a", "b", "Change (#7)", LandingMethodSquash},
		{"squash with CRLF title", 1, "a", "b", "Change (#7)\r\nbody", LandingMethodSquash},
		{"number only in body", 1, "a", "b", "Change\n\n(#7)", ""},
		{"different number", 1, "a", "b", "Change (#70)", ""},
		{"ambiguous", 1, "a", "b", "Change", ""},
		{"zero parents not squash", 0, "a", "b", "Change (#7)", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, LandingMethod(tt.parents, tt.landed, tt.head, 7, func() string { return tt.title }))
		})
	}
}
