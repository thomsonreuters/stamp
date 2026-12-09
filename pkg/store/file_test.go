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
	"os"
	"path/filepath"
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
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, store.BundleDigest(bundle)+".sigstore.json")))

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
