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

package store_test

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/store"
	"github.com/thomsonreuters/stamp/pkg/store/storetest"
)

func fileHarness(prefix string, noHardLinks bool) storetest.Harness {
	return storetest.Harness{
		New: func(t *testing.T, limits store.Limits, obs store.Observer) store.Store {
			t.Helper()
			s, err := store.NewFileStore(store.FileConfig{
				Root: t.TempDir(), Prefix: prefix, Limits: limits, Observer: obs, NoHardLinks: noHardLinks,
			})
			require.NoError(t, err)
			return s
		},
		Inject: func(t *testing.T, s store.Store, key store.Key, name string, data []byte) {
			t.Helper()
			fileStore, ok := s.(*store.FileStore)
			require.True(t, ok, "the harness builds file stores")
			dir := filepath.Join(fileStore.Root(), filepath.FromSlash(store.JoinPrefix(prefix, key.Prefix())))
			require.NoError(t, os.MkdirAll(dir, 0o755))
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), data, 0o644))
		},
	}
}

func TestFileStore_Contract(t *testing.T) {
	storetest.Run(t, fileHarness("", false))
}

func TestFileStore_Contract_WithPrefix(t *testing.T) {
	storetest.Run(t, fileHarness("team-1/prod", false))
}

func TestNewFileStore_Validation(t *testing.T) {
	_, err := store.NewFileStore(store.FileConfig{})
	require.Error(t, err)

	_, err = store.NewFileStore(store.FileConfig{Root: t.TempDir(), Prefix: "../escape"})
	require.ErrorIs(t, err, store.ErrInvalidKey)
}

func TestFileStore_HealthCheck(t *testing.T) {
	ctx := t.Context()

	missing, err := store.NewFileStore(store.FileConfig{Root: filepath.Join(t.TempDir(), "absent")})
	require.NoError(t, err)
	require.Error(t, missing.HealthCheck(ctx))

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o644))
	notDir, err := store.NewFileStore(store.FileConfig{Root: file})
	require.NoError(t, err)
	require.Error(t, notDir.HealthCheck(ctx))

	ok, err := store.NewFileStore(store.FileConfig{Root: t.TempDir()})
	require.NoError(t, err)
	assert.NoError(t, ok.HealthCheck(ctx))
}

const testValue = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"

func TestFileStore_LeavesNoTempFilesAndKeepsLayout(t *testing.T) {
	root := t.TempDir()
	s, err := store.NewFileStore(store.FileConfig{Root: root})
	require.NoError(t, err)
	const value = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
	bundle := []byte(`{"layout":true}`)

	_, err = s.Put(t.Context(), bundle, []intoto.Subject{{Digest: map[string]string{"sha256": value}}})
	require.NoError(t, err)

	want := filepath.Join(root, "sha256", value, store.BundleDigest(bundle)+".sigstore.json")
	data, err := os.ReadFile(want)
	require.NoError(t, err)
	assert.Equal(t, bundle, data)

	tmp, err := os.ReadDir(filepath.Join(root, ".tmp"))
	require.NoError(t, err)
	assert.Empty(t, tmp, "temporary files must be removed")
}

func TestFileStore_SymlinkIsDropped(t *testing.T) {
	root := t.TempDir()
	s, err := store.NewFileStore(store.FileConfig{Root: root})
	require.NoError(t, err)
	const value = "a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8a3f8"
	bundle := []byte(`{"linked":true}`)

	outside := filepath.Join(t.TempDir(), "outside.json")
	require.NoError(t, os.WriteFile(outside, bundle, 0o644))
	dir := filepath.Join(root, "sha256", value)
	require.NoError(t, os.MkdirAll(dir, 0o755))
	symlinkOrSkip(t, outside, filepath.Join(dir, store.BundleDigest(bundle)+".sigstore.json"))

	got, err := s.Get(t.Context(), "sha256", value)

	require.NoError(t, err)
	assert.Empty(t, got, "a symlink must not be followed, even to matching bytes")
}

// The same contract holds on a filesystem that cannot hard-link, including the
// guarantee that exactly one of several concurrent writers creates the object.
func TestFileStore_Contract_NoHardLinks(t *testing.T) {
	restore := store.SetLinkFile(func(string, string) error { return syscall.EPERM })
	defer restore()

	storetest.Run(t, fileHarness("", true))
}

func TestFileStore_Contract_NoHardLinks_WithPrefix(t *testing.T) {
	restore := store.SetLinkFile(func(string, string) error { return syscall.EPERM })
	defer restore()

	storetest.Run(t, fileHarness("team-1/prod", true))
}

func TestFileStore_WithoutHardLinkSupportPutFailsAndSaysWhatToDo(t *testing.T) {
	restore := store.SetLinkFile(func(from, to string) error {
		return &os.LinkError{Op: "link", Old: from, New: to, Err: syscall.EPERM}
	})
	defer restore()
	root := t.TempDir()
	s, err := store.NewFileStore(store.FileConfig{Root: root})
	require.NoError(t, err)

	_, err = s.Put(t.Context(), []byte(`{"n":1}`), []intoto.Subject{{Digest: map[string]string{"sha256": testValue}}})

	require.Error(t, err)
	assert.Contains(t, err.Error(), "NoHardLinks", "the error says how to fix it")
	got, getErr := s.Get(t.Context(), "sha256", testValue)
	require.NoError(t, getErr)
	assert.Empty(t, got, "nothing is left behind by a failed write")
	staged, readErr := os.ReadDir(filepath.Join(root, ".tmp"))
	require.NoError(t, readErr)
	assert.Empty(t, staged, "the staged temporary file is removed")
}

func TestFileStore_NoHardLinksNeverTouchesTheLinkPath(t *testing.T) {
	calls := 0
	restore := store.SetLinkFile(func(string, string) error { calls++; return nil })
	defer restore()
	s, err := store.NewFileStore(store.FileConfig{Root: t.TempDir(), NoHardLinks: true})
	require.NoError(t, err)

	_, err = s.Put(t.Context(), []byte(`{"n":1}`), []intoto.Subject{{Digest: map[string]string{"sha256": testValue}}})

	require.NoError(t, err)
	assert.Zero(t, calls)
}

func TestFileStore_NoHardLinksLeavesAnExistingObjectAlone(t *testing.T) {
	root := t.TempDir()
	s, err := store.NewFileStore(store.FileConfig{Root: root, NoHardLinks: true})
	require.NoError(t, err)
	bundle := []byte(`{"n":1}`)
	target := filepath.Join(root, "sha256", testValue, store.BundleDigest(bundle)+".sigstore.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(target), 0o755))
	require.NoError(t, os.WriteFile(target, []byte("planted"), 0o644))

	result, err := s.Put(t.Context(), bundle, []intoto.Subject{{Digest: map[string]string{"sha256": testValue}}})

	require.NoError(t, err)
	assert.True(t, result.Objects[0].Existed)
	data, readErr := os.ReadFile(target)
	require.NoError(t, readErr)
	assert.Equal(t, "planted", string(data), "an existing object is never replaced, as with the hard-link path")
}

// symlinkOrSkip makes newname a symbolic link to oldname. Creating one needs a
// privilege some Windows accounts lack, and the test cannot run there.
func symlinkOrSkip(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		t.Skipf("cannot create symbolic links here: %v", err)
	}
}

// entriesUnder returns every file and directory below dir, sorted and
// slash-separated, so a test can say nothing at all was created there.
func entriesUnder(t *testing.T, dir string) []string {
	t.Helper()
	var entries []string
	require.NoError(t, filepath.WalkDir(dir, func(p string, _ os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if rel, relErr := filepath.Rel(dir, p); relErr == nil && rel != "." {
			entries = append(entries, filepath.ToSlash(rel))
		}
		return nil
	}))
	return entries
}

// escapeCase puts a symbolic link at linkAt, a path inside the store root, that
// leads to a directory outside it.
type escapeCase struct {
	name   string
	prefix string
	linkAt string
	// parents are real directories to create above linkAt.
	parents []string
	// writeOnly marks a link the read path never goes through.
	writeOnly bool
}

func escapeCases(value string) []escapeCase {
	return []escapeCase{
		{name: "the algorithm directory", linkAt: "sha256"},
		{name: "the value directory", linkAt: "sha256/" + value, parents: []string{"sha256"}},
		{name: "the first prefix directory", prefix: "team-1/prod", linkAt: "team-1"},
		{name: "the second prefix directory", prefix: "team-1/prod", linkAt: "team-1/prod", parents: []string{"team-1"}},
		{name: "the staging directory", linkAt: ".tmp", writeOnly: true},
	}
}

// A symbolic link in a directory above an object must not take the store
// outside its root. The old code only Lstat'ed the last path component, so
// root/sha256 -> elsewhere made Put write there and Get read from there.
func TestFileStore_AncestorSymlinkCannotEscapeTheRoot(t *testing.T) {
	bundle := []byte(`{"stored":"under the root"}`)
	digest := store.BundleDigest(bundle)
	subjects := []intoto.Subject{{Digest: map[string]string{"sha256": testValue}}}

	for _, tt := range escapeCases(testValue) {
		for _, noHardLinks := range []bool{false, true} {
			if noHardLinks && tt.linkAt == ".tmp" {
				continue // the exclusive-create path never stages
			}
			mode := "with hard links"
			if noHardLinks {
				mode = "without hard links"
			}
			t.Run(tt.name+", "+mode, func(t *testing.T) {
				root, outside := t.TempDir(), t.TempDir()
				for _, parent := range tt.parents {
					require.NoError(t, os.MkdirAll(filepath.Join(root, filepath.FromSlash(parent)), 0o755))
				}
				symlinkOrSkip(t, outside, filepath.Join(root, filepath.FromSlash(tt.linkAt)))
				counters := &store.Counters{}
				s, err := store.NewFileStore(store.FileConfig{Root: root, Prefix: tt.prefix, NoHardLinks: noHardLinks, Observer: counters})
				require.NoError(t, err)

				// Writing: refused, and nothing is created through the link.
				_, err = s.Put(t.Context(), bundle, subjects)
				require.ErrorIs(t, err, store.ErrUnsafePath)
				assert.Equal(t, store.ErrorKindUnsafePath, store.ErrorKind(err))
				assert.Empty(t, entriesUnder(t, outside), "nothing may be written outside the root")
				assert.EqualValues(t, 1, counters.Snapshot().WritesFailed, "the refusal is reported as a failed write")

				if tt.writeOnly {
					return
				}

				// Reading: plant a valid bundle where the link leads, in the layout the
				// store would read. It must not be returned, and must not read as empty.
				objectRel := path.Join(tt.prefix, "sha256", testValue, digest+".sigstore.json")
				planted := filepath.Join(outside, filepath.FromSlash(strings.TrimPrefix(objectRel, tt.linkAt+"/")))
				require.NoError(t, os.MkdirAll(filepath.Dir(planted), 0o755))
				require.NoError(t, os.WriteFile(planted, bundle, 0o644))

				got, err := s.Get(t.Context(), "sha256", testValue)

				require.ErrorIs(t, err, store.ErrUnsafePath, "a redirected prefix is an error, never an empty or a partial answer")
				assert.Nil(t, got, "the bundle outside the root must not be returned")
				assert.EqualValues(t, 1, counters.Snapshot().GetErrors)
			})
		}
	}
}

func TestFileStore_RefusesOtherKindsOfLinkBelowTheRoot(t *testing.T) {
	bundle := []byte(`{"n":1}`)
	subjects := []intoto.Subject{{Digest: map[string]string{"sha256": testValue}}}

	tests := []struct {
		name  string
		setup func(t *testing.T, root string)
	}{
		{"a dangling link", func(t *testing.T, root string) {
			symlinkOrSkip(t, filepath.Join(t.TempDir(), "does-not-exist"), filepath.Join(root, "sha256"))
		}},
		{"a link to a file", func(t *testing.T, root string) {
			target := filepath.Join(t.TempDir(), "a-file")
			require.NoError(t, os.WriteFile(target, []byte("x"), 0o644))
			symlinkOrSkip(t, target, filepath.Join(root, "sha256"))
		}},
		{"a link that stays inside the root", func(t *testing.T, root string) {
			require.NoError(t, os.MkdirAll(filepath.Join(root, "elsewhere-in-the-store"), 0o755))
			symlinkOrSkip(t, filepath.Join(root, "elsewhere-in-the-store"), filepath.Join(root, "sha256"))
		}},
		{"a link to the root's own parent", func(t *testing.T, root string) {
			symlinkOrSkip(t, filepath.Dir(root), filepath.Join(root, "sha256"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			tt.setup(t, root)
			s, err := store.NewFileStore(store.FileConfig{Root: root})
			require.NoError(t, err)

			_, putErr := s.Put(t.Context(), bundle, subjects)
			_, getErr := s.Get(t.Context(), "sha256", testValue)

			require.ErrorIs(t, putErr, store.ErrUnsafePath, "the store never follows a link below its root, wherever it points")
			require.ErrorIs(t, getErr, store.ErrUnsafePath)
		})
	}
}

// The root directory itself may be a link: that is the operator's choice. What
// is refused is a link below it.
func TestFileStore_ASymlinkedRootIsFine(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "store")
	symlinkOrSkip(t, target, link)
	s, err := store.NewFileStore(store.FileConfig{Root: link})
	require.NoError(t, err)
	bundle := []byte(`{"n":1}`)

	_, err = s.Put(t.Context(), bundle, []intoto.Subject{{Digest: map[string]string{"sha256": testValue}}})
	require.NoError(t, err)
	got, err := s.Get(t.Context(), "sha256", testValue)

	require.NoError(t, err)
	assert.Equal(t, [][]byte{bundle}, got)
	assert.FileExists(t, filepath.Join(target, "sha256", testValue, store.BundleDigest(bundle)+".sigstore.json"), "it landed in the real directory")
	require.NoError(t, s.HealthCheck(t.Context()))
}

// If a link is swapped in after the explicit check has passed, the confinement
// itself must still refuse to leave the root. The check is bypassed here to show
// that the root does it on its own.
func TestFileStore_RootConfinementHoldsEvenIfTheLinkCheckIsBypassed(t *testing.T) {
	restore := store.SetAncestorCheck(func(*os.Root, string) error { return nil })
	defer restore()
	root, outside := t.TempDir(), t.TempDir()
	symlinkOrSkip(t, outside, filepath.Join(root, "sha256"))
	bundle := []byte(`{"n":1}`)
	planted := filepath.Join(outside, testValue, store.BundleDigest(bundle)+".sigstore.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(planted), 0o755))
	require.NoError(t, os.WriteFile(planted, bundle, 0o644))
	before := entriesUnder(t, outside)
	s, err := store.NewFileStore(store.FileConfig{Root: root})
	require.NoError(t, err)

	_, putErr := s.Put(t.Context(), []byte(`{"another":"bundle"}`), []intoto.Subject{{Digest: map[string]string{"sha256": testValue}}})
	got, getErr := s.Get(t.Context(), "sha256", testValue)

	require.Error(t, putErr, "the write must not go through the link")
	assert.Equal(t, before, entriesUnder(t, outside), "nothing was created outside the root")
	require.Error(t, getErr, "the read must not go through the link")
	assert.Nil(t, got)
}

// A directory holding more entries than the object limit is refused as soon as
// the limit is passed, whatever the batch size the listing reads in, and a
// directory holding exactly the limit is still read.
func TestFileStore_ListingStopsAtTheObjectLimit(t *testing.T) {
	for _, limit := range []int{1, 2, 255, 256, 257, 600} {
		for _, extra := range []int{0, 1} {
			t.Run(fmt.Sprintf("limit=%d/extra=%d", limit, extra), func(t *testing.T) {
				root := t.TempDir()
				s, err := store.NewFileStore(store.FileConfig{Root: root, Limits: store.Limits{MaxObjects: limit}})
				require.NoError(t, err)
				dir := filepath.Join(root, "sha256", testValue)
				require.NoError(t, os.MkdirAll(dir, 0o755))
				for i := range limit + extra {
					require.NoError(t, os.WriteFile(filepath.Join(dir, fmt.Sprintf("junk-%04d", i)), nil, 0o644))
				}

				got, err := s.Get(t.Context(), "sha256", testValue)
				if extra == 0 {
					require.NoError(t, err, "exactly the limit is allowed")
					assert.Empty(t, got, "junk names are not bundles")
					return
				}
				require.ErrorIs(t, err, store.ErrTooManyObjects)
				assert.Empty(t, got)
			})
		}
	}
}
