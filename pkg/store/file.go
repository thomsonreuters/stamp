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
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/thomsonreuters/stamp/pkg/intoto"
)

// tmpDirName holds in-progress writes. It sits at the store root, outside every
// subject prefix, so a half-written file is never listed by Get.
const tmpDirName = ".tmp"

const (
	dirMode  os.FileMode = 0o755
	fileMode os.FileMode = 0o644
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

// linkFile creates a hard link. It is a variable so tests can make it fail.
var linkFile = os.Link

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

// path returns the filesystem path of an object name.
func (s *FileStore) path(name string) string {
	return filepath.Join(s.root, filepath.FromSlash(JoinPrefix(s.prefix, name)))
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

	dir := s.path(key.Prefix())
	listing, err := s.list(dir)
	if err != nil {
		return getResult{key: key}, fmt.Errorf("list %s: %w", key.Prefix(), err)
	}

	bundles, dropped, err := collectBundles(ctx, key.Prefix(), listing, s.limits, s.parallelism, s.observer,
		func(_ context.Context, info ObjectInfo) ([]byte, error) {
			return s.readObject(filepath.Join(dir, info.Name))
		})
	return getResult{key: key, bundles: bundles, dropped: dropped}, err
}

// list returns the entries of dir and reports the listing. A directory that
// does not exist is an empty prefix.
func (s *FileStore) list(dir string) ([]ObjectInfo, error) {
	start := time.Now()
	listing, err := listDir(dir)
	s.observer.ObserveList(ListEvent{Duration: time.Since(start), Pages: 1, Objects: len(listing), Err: err})
	return listing, err
}

func listDir(dir string) ([]ObjectInfo, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	listing := make([]ObjectInfo, 0, len(entries))
	for _, entry := range entries {
		info, infoErr := entry.Info()
		if infoErr != nil {
			return nil, fmt.Errorf("stat %s: %w", entry.Name(), infoErr)
		}
		listing = append(listing, ObjectInfo{Name: entry.Name(), Size: info.Size()})
	}
	return listing, nil
}

// readObject reads one regular file. Anything else, such as a symlink or a
// directory, reads as no data and is dropped by the digest check.
func (s *FileStore) readObject(path string) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil
	}

	file, err := os.Open(path)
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
		return nil, fmt.Errorf("%w: %s", ErrObjectTooLarge, filepath.Base(path))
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

	digest := BundleDigest(bundle)
	result := &PutResult{Objects: make([]PutObject, 0, len(keys))}
	for _, key := range keys {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		target := s.path(key.ObjectName(digest))
		writeStart := time.Now()
		created, writeErr := s.writeNew(target, bundle)
		s.observer.ObserveWrite(WriteEvent{
			Key: key, Duration: time.Since(writeStart), Outcome: writeOutcome(!created, writeErr), Attempts: 1, Err: writeErr,
		})
		if writeErr != nil {
			return nil, fmt.Errorf("write %s: %w", key, writeErr)
		}
		result.Objects = append(result.Objects, PutObject{
			Key:      key,
			Location: target,
			ID:       digest,
			Existed:  !created,
		})
	}
	result.Timestamp = time.Now()
	return result, nil
}

// writeNew writes data to target only if target does not exist, and reports
// whether it created it.
func (s *FileStore) writeNew(target string, data []byte) (bool, error) {
	if err := os.MkdirAll(filepath.Dir(target), dirMode); err != nil {
		return false, err
	}
	if s.noHardLinks {
		return writeExclusive(target, data)
	}

	staged, err := s.stage(data)
	if err != nil {
		return false, err
	}
	defer func() { _ = os.Remove(staged) }()

	// The link fails if the target exists: the filesystem's conditional write.
	// A reader never sees a partial file, because the target appears whole.
	switch linkErr := linkFile(staged, target); {
	case linkErr == nil:
		return true, nil
	case errors.Is(linkErr, fs.ErrExist):
		return false, nil
	default:
		return false, fmt.Errorf("%w (if this filesystem cannot create hard links, set NoHardLinks)", linkErr)
	}
}

// stage writes data to a temporary file under the store root, outside every
// subject prefix so Get never lists it, and returns its path.
func (s *FileStore) stage(data []byte) (string, error) {
	tmpDir := filepath.Join(s.root, tmpDirName)
	if err := os.MkdirAll(tmpDir, dirMode); err != nil {
		return "", err
	}
	file, err := os.CreateTemp(tmpDir, "put-*")
	if err != nil {
		return "", err
	}
	if err := writeAndSync(file, data); err != nil {
		_ = os.Remove(file.Name())
		return "", err
	}
	return file.Name(), nil
}

// writeExclusive creates target only if it does not exist and writes data to it.
func writeExclusive(target string, data []byte) (bool, error) {
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, fileMode)
	if errors.Is(err, fs.ErrExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := writeAndSync(file, data); err != nil {
		_ = os.Remove(target) // do not leave a truncated object for a later Put to trust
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
