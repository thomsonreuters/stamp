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

package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	writers    = 12
	iterations = 40
)

// kinds are the Output methods that write a message, each with the marker its
// message carries so a line can be traced back to one call.
var kinds = []string{"info", "success", "warning", "error", "progress", "debug", "list", "heading"}

var tokenPattern = regexp.MustCompile(`(info|success|warning|error|progress|debug|list|heading)-(\d+)-(\d+)`)

// emitAll calls every message method once for writer g, iteration i.
func emitAll(o *Output, g, i int) {
	o.Info("info-%d-%d", g, i)
	o.Success("success-%d-%d", g, i)
	o.Warning("warning-%d-%d", g, i)
	o.Error("error-%d-%d", g, i)
	o.Progress("progress-%d-%d", g, i)
	o.Debug("debug-%d-%d", g, i)
	o.List("list-%d-%d", g, i)
	o.Heading(fmt.Sprintf("heading-%d-%d", g, i))
	o.NewLine()
}

func expectedTokens() map[string]bool {
	want := make(map[string]bool, writers*iterations*len(kinds))
	for g := range writers {
		for i := range iterations {
			for _, kind := range kinds {
				want[fmt.Sprintf("%s-%d-%d", kind, g, i)] = true
			}
		}
	}
	return want
}

func runConcurrently(o *Output) {
	var wg sync.WaitGroup
	for g := range writers {
		wg.Go(func() {
			for i := range iterations {
				emitAll(o, g, i)
			}
		})
	}
	wg.Wait()
}

// Many goroutines share one writer, as parallel attestors do. Every message
// must arrive whole, exactly once, on a line of its own.
func TestOutput_ConcurrentMessagesStayWholeAndOnTheirOwnLine(t *testing.T) {
	// One buffer for both writers, as the simple provider does: Error shares it with the rest.
	buf := &bytes.Buffer{}
	o := New(WithWriter(buf), WithErrorWriter(buf), WithNoColor(true), WithDebug(true))

	runConcurrently(o)

	want := expectedTokens()
	seen := make(map[string]int, len(want))
	blank := 0
	for _, line := range strings.Split(strings.TrimSuffix(buf.String(), "\n"), "\n") {
		if line == "" {
			blank++
			continue
		}
		tokens := tokenPattern.FindAllString(line, -1)
		require.Len(t, tokens, 1, "a line carries exactly one message, got %q", line)
		assert.True(t, strings.HasSuffix(line, tokens[0]), "a message is not cut off or followed by another: %q", line)
		seen[tokens[0]]++
	}

	assert.Len(t, seen, len(want), "every message is present")
	for token, count := range seen {
		assert.True(t, want[token], "unexpected message %q", token)
		assert.Equal(t, 1, count, "message %q appears exactly once", token)
	}
	assert.Equal(t, 2*writers*iterations, blank, "one blank line from each Heading and each NewLine")
}

func TestOutput_ConcurrentMessagesGoToTheirOwnWriters(t *testing.T) {
	out, errs := &bytes.Buffer{}, &bytes.Buffer{}
	o := New(WithWriter(out), WithErrorWriter(errs), WithNoColor(true))

	runConcurrently(o)

	errLines := strings.Split(strings.TrimSpace(errs.String()), "\n")
	assert.Len(t, errLines, writers*iterations, "only Error writes to the error writer")
	for _, line := range errLines {
		assert.Regexp(t, `^\S+ error-\d+-\d+$`, line)
	}
	assert.NotContains(t, out.String(), "error-")
	assert.Contains(t, out.String(), "info-0-0")
}

// In JSON format every line is a document of its own, so one torn write is a
// line no consumer can parse.
func TestOutput_ConcurrentJSONLinesStayValid(t *testing.T) {
	buf := &bytes.Buffer{}
	o := New(WithWriter(buf), WithErrorWriter(buf), WithFormat(LogFormatJSON), WithDebug(true))

	runConcurrently(o)

	want := expectedTokens()
	seen := make(map[string]bool, len(want))
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	for _, line := range lines {
		var msg JSONMessage
		require.NoError(t, json.Unmarshal([]byte(line), &msg), "every line is one valid JSON document: %q", line)
		if msg.Message != "" {
			seen[msg.Message] = true
		}
	}

	for token := range want {
		assert.True(t, seen[token], "message %q is missing", token)
	}
	assert.GreaterOrEqual(t, len(lines), len(want))
}

func TestOutput_ConcurrentDataLinesStayValid(t *testing.T) {
	buf := &bytes.Buffer{}
	o := New(WithWriter(buf), WithNoColor(true))

	var wg sync.WaitGroup
	for g := range writers {
		wg.Go(func() {
			for i := range iterations {
				require.NoError(t, o.Data(nil, "data", map[string]any{"writer": g, "iteration": i, "pad": strings.Repeat("x", 512)}))
				require.NoError(t, o.DataBatch([]any{map[string]any{"writer": g, "iteration": i}}))
			}
		})
	}
	wg.Wait()

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	assert.Len(t, lines, 2*writers*iterations)
	for _, line := range lines {
		var doc any
		require.NoError(t, json.Unmarshal([]byte(line), &doc), "a data document is never torn: %.80q", line)
	}
}

// Writing while settings change is the situation Output promises to handle.
func TestOutput_ConcurrentWritesWhileSettingsChange(t *testing.T) {
	buf := &bytes.Buffer{}
	o := New(WithWriter(buf), WithErrorWriter(buf), WithNoColor(true))

	var wg sync.WaitGroup
	for g := range writers {
		wg.Go(func() {
			for i := range iterations {
				emitAll(o, g, i)
				o.SetQuiet(i%3 == 0)
				o.SetDebug(i%2 == 0)
				o.SetNoColor(i%2 == 1)
				_ = o.IsQuiet()
				_ = o.Writer()
			}
		})
	}
	wg.Wait()

	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		assert.LessOrEqual(t, len(tokenPattern.FindAllString(line, -1)), 1, "no line holds two messages: %q", line)
	}
}
