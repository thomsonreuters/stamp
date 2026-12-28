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

package store

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thomsonreuters/stamp/pkg/intoto"
)

// tmpDirName holds in-progress writes. It sits at the store root, outside every
// subject prefix, so a half-written file is never listed by Get.
const tmpDirName = ".tmp"

const (
	dirMode  os.FileMode = 0o755
	fileMode os.FileMode = 0o644

	// stagingMode is the mode of a staged file until it is linked into place;
	// writeAndSync then applies fileMode.
	stagingMode os.FileMode = 0o600
)

// FileConfig configures a FileStore.
type FileConfig struct {
	// Root is the directory the store lives in. It is created on first write.
	Root string

	// Prefix is an optional sub-directory under Root, for sharing one root.
	Prefix string

	// Limits bound what Get and Put accept. Zero fields take the defaults.
	Limits Limits

	// Parallelism is how many objects Get reads at once. Zero takes the default.
	Parallelism int

	// Observer receives metrics events. Nil discards them.
	Observer Observer

	// NoHardLinks is for filesystems that cannot create hard links, such as some
	// network and FUSE mounts and FAT. Put normally stages a temporary file and
	// hard-links it into place, so a reader never sees a partial object. With
	// this set, Put creates the object directly with an exclusive create, which
	// is still atomic about who creates it but exposes the object while it is
	// being written. A crash mid-write can leave a truncated object: Get drops
	// it, but a later Put will not replace it, so delete it by hand.
	NoHardLinks bool
}

// FileStore is a Store backed by a directory. It uses the same layout as the
// S3 store, so a synced folder and a shared directory are interchangeable.
type FileStore struct {
	root        string
	prefix      string
	limits      Limits
	parallelism int
	observer    Observer
	noHardLinks bool
}

var _ Store = (*FileStore)(nil)

// linkFile creates a hard link inside root. It is a variable so tests can make it fail.
var linkFile = func(root *os.Root, oldname, newname string) error { return root.Link(oldname, newname) }

// checkAncestors refuses a directory path that has a symbolic link in it. It is
// a variable so a test can bypass it and show that the root confinement holds
// on its own, as it must if a link is swapped in after the check.
var checkAncestors = checkNoSymlinks

// NewFileStore returns a store rooted at cfg.Root.
func NewFileStore(cfg FileConfig) (*FileStore, error) {
	if cfg.Root == "" {
		return nil, errors.New("file store root is required")
	}
	if err := ValidatePrefix(cfg.Prefix); err != nil {
		return nil, err
	}
	return &FileStore{
		root:        cfg.Root,
		prefix:      cfg.Prefix,
		limits:      cfg.Limits.WithDefaults(),
		parallelism: cfg.Parallelism,
		observer:    observerOrNop(cfg.Observer),
		noHardLinks: cfg.NoHardLinks,
	}, nil
}

// Root returns the store root directory.
func (s *FileStore) Root() string { return s.root }

// rel returns the path of an object name inside the root, slash-separated.
func (s *FileStore) rel(name string) string {
	return JoinPrefix(s.prefix, name)
}

// path returns where an object lives on disk. It is for reporting only:
// operations use root-relative paths through an os.Root and never this string,
// so a symbolic link in it cannot lead them outside the root.
func (s *FileStore) path(name string) string {
	return filepath.Join(s.root, filepath.FromSlash(s.rel(name)))
}

// Get returns every verified bundle stored under the subject digest.
func (s *FileStore) Get(ctx context.Context, algorithm, value string) ([][]byte, error) {
	start := time.Now()
	res, err := s.get(ctx, algorithm, value)
	reportGet(s.observer, start, res, err)
	return res.bundles, err
}

func (s *FileStore) get(ctx context.Context, algorithm, value string) (getResult, error) {
	key, err := NewKey(algorithm, value)
	if err != nil {
		return getResult{}, err
	}
	if ctxErr := ctx.Err(); ctxErr != nil {
		return getResult{key: key}, ctxErr
	}

	root, err := os.OpenRoot(s.root)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		root = nil // nothing has been stored yet: every prefix is empty
	case err != nil:
		return getResult{key: key}, fmt.Errorf("open the store root: %w", err)
	default:
		defer func() { _ = root.Close() }()
	}

	dir := strings.TrimSuffix(s.rel(key.Prefix()), "/")
	listing, err := s.list(root, dir)
	if err != nil {
		return getResult{key: key}, fmt.Errorf("list %s: %w", key.Prefix(), err)
	}

	bundles, dropped, err := collectBundles(ctx, key.Prefix(), listing, s.limits, s.parallelism, s.observer,
		func(_ context.Context, info ObjectInfo) ([]byte, error) {
			return s.readObject(root, path.Join(dir, info.Name))
		})
	return getResult{key: key, bundles: bundles, dropped: dropped}, err
}

// list returns the entries of dir and reports the listing. A directory that
// does not exist is an empty prefix.
func (s *FileStore) list(root *os.Root, dir string) ([]ObjectInfo, error) {
	start := time.Now()
	listing, err := listDir(root, dir, s.limits.WithDefaults().MaxObjects)
	s.observer.ObserveList(ListEvent{Duration: time.Since(start), Pages: 1, Objects: len(listing), Err: err})
	return listing, err
}

// listDir lists dir, a slash-separated path inside root. A nil root, or a
// directory that does not exist, is empty. A symbolic link on the way is an
// error, not an empty answer: failing closed keeps a redirect from hiding or
// supplying evidence.
//
// The directory is read in bounded batches and never holds more than limit
// entries in memory: as soon as one more than limit has been seen the listing
// fails with ErrTooManyObjects, before any entry is sorted or stat'ed. A prefix
// full of junk therefore costs a bounded amount of work.
func listDir(root *os.Root, dir string, limit int) ([]ObjectInfo, error) {
	if root == nil {
		return nil, nil
	}
	if err := checkAncestors(root, dir); err != nil {
		return nil, err
	}

	handle, err := root.Open(filepath.FromSlash(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = handle.Close() }()

	names, err := readNames(handle, limit)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", dir, err)
	}
	slices.Sort(names)

	listing := make([]ObjectInfo, 0, len(names))
	for _, name := range names {
		// Lstat through the root, not the directory entry's own Info, which
		// would stat by plain path.
		info, statErr := root.Lstat(filepath.FromSlash(path.Join(dir, name)))
		if statErr != nil {
			return nil, fmt.Errorf("stat %s: %w", name, statErr)
		}
		listing = append(listing, ObjectInfo{Name: name, Size: info.Size()})
	}
	return listing, nil
}

// listBatch is how many directory entries are read at a time.
const listBatch = 256

// readNames returns the names in an open directory, or ErrTooManyObjects once
// more than limit have been seen.
func readNames(handle *os.File, limit int) ([]string, error) {
	var names []string
	for {
		batch, err := handle.Readdirnames(min(listBatch, limit+1-len(names)))
		names = append(names, batch...)
		if len(names) > limit {
			return nil, fmt.Errorf("%w: more than %d objects, limit is %d", ErrTooManyObjects, limit, limit)
		}
		if errors.Is(err, io.EOF) {
			return names, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// readObject reads one regular file, given its path inside root. Anything else,
// such as a symlink or a directory, reads as no data and is dropped by the
// digest check.
func (s *FileStore) readObject(root *os.Root, rel string) ([]byte, error) {
	native := filepath.FromSlash(rel)
	info, err := root.Lstat(native)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}

	file, err := root.Open(native)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	// Read one byte past the limit so a file that grew after listing is caught.
	data, err := io.ReadAll(io.LimitReader(file, s.limits.MaxObjectSize+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > s.limits.MaxObjectSize {
		return nil, fmt.Errorf("%w: %s", ErrObjectTooLarge, path.Base(rel))
	}
	return data, nil
}

// Put writes the bundle under every usable subject digest. A key that already
// holds the object is left untouched.
func (s *FileStore) Put(ctx context.Context, bundle []byte, subjects []intoto.Subject, _ ...PutOption) (*PutResult, error) {
	keys, err := CheckPut(bundle, subjects, s.limits)
	if err != nil {
		return nil, err
	}

	root, err := s.openRootForWrite()
	if err != nil {
		// Every key would fail the same way; report the first, as a failed write.
		s.observer.ObserveWrite(WriteEvent{Key: keys[0], Outcome: WriteFailed, Attempts: 1, Err: err})
		return nil, fmt.Errorf("write %s: %w", keys[0], err)
	}
	defer func() { _ = root.Close() }()

	digest := BundleDigest(bundle)
	result := &PutResult{Objects: make([]PutObject, 0, len(keys))}
	for _, key := range keys {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		name := key.ObjectName(digest)
		writeStart := time.Now()
		created, writeErr := s.writeNew(root, s.rel(name), bundle)
		s.observer.ObserveWrite(WriteEvent{
			Key: key, Duration: time.Since(writeStart), Outcome: writeOutcome(!created, writeErr), Attempts: 1, Err: writeErr,
		})
		if writeErr != nil {
			return nil, fmt.Errorf("write %s: %w", key, writeErr)
		}
		result.Objects = append(result.Objects, PutObject{
			Key:      key,
			Location: s.path(name),
			ID:       digest,
			Existed:  !created,
		})
	}
	result.Timestamp = time.Now()
	return result, nil
}

// openRootForWrite creates the store root if it is missing and opens it for
// confined access. The root directory itself may be a symbolic link: that is
// the operator's choice. Nothing below it may be.
func (s *FileStore) openRootForWrite() (*os.Root, error) {
	if err := os.MkdirAll(s.root, dirMode); err != nil {
		return nil, fmt.Errorf("create the store root: %w", err)
	}
	root, err := os.OpenRoot(s.root)
	if err != nil {
		return nil, fmt.Errorf("open the store root: %w", err)
	}
	return root, nil
}

// ensureDir creates dir, a slash-separated path inside root, refusing to go
// through a symbolic link.
func ensureDir(root *os.Root, dir string) error {
	if err := checkAncestors(root, dir); err != nil {
		return err
	}
	return root.MkdirAll(filepath.FromSlash(dir), dirMode)
}

// checkNoSymlinks fails with ErrUnsafePath if any directory on the way to dir,
// which is slash-separated and inside root, is a symbolic link or another
// redirect. A component that does not exist yet ends the check: nothing below
// it can be a link. This is the clear error; the os.Root is the backstop that
// still refuses to leave the root if a link is swapped in after this runs.
func checkNoSymlinks(root *os.Root, dir string) error {
	current := ""
	for part := range strings.SplitSeq(dir, "/") {
		if part == "" {
			continue
		}
		current = path.Join(current, part)
		info, err := root.Lstat(filepath.FromSlash(current))
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("inspect %s: %w", current, err)
		}
		if info.Mode()&(fs.ModeSymlink|fs.ModeIrregular) != 0 {
			return fmt.Errorf("%w: %s is a symbolic link or other redirect, and the store does not follow those below its root",
				ErrUnsafePath, current)
		}
	}
	return nil
}

// writeNew writes data to rel, a path inside root, only if it does not exist,
// and reports whether it created it.
func (s *FileStore) writeNew(root *os.Root, rel string, data []byte) (bool, error) {
	if err := ensureDir(root, path.Dir(rel)); err != nil {
		return false, err
	}
	if s.noHardLinks {
		return writeExclusive(root, rel, data)
	}

	staged, err := s.stage(root, data)
	if err != nil {
		return false, err
	}
	defer func() { _ = root.Remove(filepath.FromSlash(staged)) }()

	// The link fails if the target exists: the filesystem's conditional write.
	// A reader never sees a partial file, because the target appears whole.
	switch linkErr := linkFile(root, filepath.FromSlash(staged), filepath.FromSlash(rel)); {
	case linkErr == nil:
		return true, nil
	case errors.Is(linkErr, fs.ErrExist):
		return false, nil
	default:
		return false, fmt.Errorf("%w (if this filesystem cannot create hard links, set NoHardLinks)", linkErr)
	}
}

// stagingAttempts is how many random names stage tries before giving up.
const stagingAttempts = 8

// stage writes data to a temporary file under the store root, outside every
// subject prefix so Get never lists it, and returns its root-relative path.
// The name is random and the file is created exclusively, inside the root, so
// it cannot land anywhere else.
func (s *FileStore) stage(root *os.Root, data []byte) (string, error) {
	if err := ensureDir(root, tmpDirName); err != nil {
		return "", err
	}
	for range stagingAttempts {
		name := path.Join(tmpDirName, "put-"+rand.Text())
		file, err := root.OpenFile(filepath.FromSlash(name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, stagingMode)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := writeAndSync(file, data); err != nil {
			_ = root.Remove(filepath.FromSlash(name))
			return "", err
		}
		return name, nil
	}
	return "", errors.New("could not find an unused staging file name")
}

// writeExclusive creates rel, a path inside root, only if it does not exist and
// writes data to it.
func writeExclusive(root *os.Root, rel string, data []byte) (bool, error) {
	native := filepath.FromSlash(rel)
	file, err := root.OpenFile(native, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := writeAndSync(file, data); err != nil {
		_ = root.Remove(native) // do not leave a truncated object for a later Put to trust
		return false, err
	}
	return true, nil
}

// writeAndSync writes data, makes it durable, applies the object's mode and
// closes file, which it closes on every path.
func writeAndSync(file *os.File, data []byte) error {
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Chmod(fileMode); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// HealthCheck verifies the store root exists and is a directory.
func (s *FileStore) HealthCheck(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(s.root)
	if err != nil {
		return fmt.Errorf("store root: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("store root %s is not a directory", s.root)
	}
	return nil
}
