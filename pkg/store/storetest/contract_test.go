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

package storetest

import (
	"go/ast"
	"go/parser"
	"go/token"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// caseFunctions returns the names of every top-level function in contract.go
// shaped like a case: func(t *testing.T, h Harness).
func caseFunctions(t *testing.T) []string {
	t.Helper()

	file, err := parser.ParseFile(token.NewFileSet(), "contract.go", nil, 0)
	require.NoError(t, err)

	var names []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Type.Params == nil || len(fn.Type.Params.List) != 2 || fn.Type.Results != nil {
			continue
		}
		first, second := fn.Type.Params.List[0], fn.Type.Params.List[1]
		if typeString(first.Type) == "*testing.T" && typeString(second.Type) == "Harness" && fn.Name.Name != "Run" {
			names = append(names, fn.Name.Name)
		}
	}
	return names
}

func typeString(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return "*" + typeString(e.X)
	case *ast.SelectorExpr:
		return typeString(e.X) + "." + e.Sel.Name
	default:
		return ""
	}
}

// registeredFunctions returns the names of the functions cases() lists.
func registeredFunctions() []string {
	var names []string
	for _, fn := range cases() {
		full := runtime.FuncForPC(reflect.ValueOf(fn).Pointer()).Name()
		names = append(names, full[strings.LastIndex(full, ".")+1:])
	}
	return names
}

// A case that is written but not listed in cases() never runs, and the suite
// still passes. This is how a whole group of observer cases once went unrun.
func TestEveryCaseIsRegistered(t *testing.T) {
	written := caseFunctions(t)
	require.NotEmpty(t, written, "the parser found no case functions; this guard would pass vacuously")

	assert.ElementsMatch(t, written, registeredFunctions(),
		"every func(t *testing.T, h Harness) in contract.go must be listed in cases(), and the other way round")
}

func TestCaseNamesAreUniqueAndEachCaseIsListedOnce(t *testing.T) {
	seen := map[string]bool{}
	for _, name := range registeredFunctions() {
		assert.False(t, seen[name], "%s is registered under two names", name)
		seen[name] = true
	}
	assert.Len(t, cases(), len(seen))
}
