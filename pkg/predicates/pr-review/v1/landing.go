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
	"fmt"
	"strings"
)

// LandingMethod classifies how a pull request landed, using only facts that make the answer
// unambiguous. It returns LandingMethodMerge for two or more parents, LandingMethodRebase when the
// landed SHA equals the pull request head SHA, and LandingMethodSquash for a single-parent commit
// whose title (first line) contains "(#<number>)". Otherwise it returns "" (unknown).
// landedCommitMessage is called only when the message is needed to decide.
func LandingMethod(parentCount int, landedSHA, headSHA string, number int64, landedCommitMessage func() string) string {
	if parentCount >= 2 {
		return LandingMethodMerge
	}
	if landedSHA == headSHA {
		return LandingMethodRebase
	}
	if parentCount != 1 {
		return ""
	}
	title, _, _ := strings.Cut(landedCommitMessage(), "\n")
	if strings.Contains(strings.TrimSuffix(title, "\r"), fmt.Sprintf("(#%d)", number)) {
		return LandingMethodSquash
	}
	return ""
}
