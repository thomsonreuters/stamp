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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/thomsonreuters/stamp/pkg/intoto"
)

// ObjectSuffix is the file name suffix of every stored bundle.
const ObjectSuffix = ".sigstore.json"

// ContentType is the media type of a stored Sigstore bundle.
const ContentType = "application/vnd.dev.sigstore.bundle.v0.3+json"

// Digest algorithm names, exactly as they appear in an in-toto subject.
const (
	AlgorithmSHA256    = "sha256"
	AlgorithmGitCommit = "gitCommit"
	AlgorithmGitTree   = "gitTree"
)

// algorithms is the allow-list of digest names usable as a key. Matching is
// exact. sha1 is deliberately absent: the git attestor keeps it only for
// compatibility, and the commit is keyed as gitCommit.
var algorithms = []string{AlgorithmSHA256, AlgorithmGitCommit, AlgorithmGitTree}

// valuePattern accepts lowercase hex only. The length bounds cover SHA-1
// through SHA-512 digests and reject trivially short values.
var valuePattern = regexp.MustCompile(`^[0-9a-f]{16,128}$`)

// bundleDigestPattern matches the SHA-256 hex digest in an object name.
var bundleDigestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Algorithms returns the digest names that can be used as a key.
func Algorithms() []string {
	return slices.Clone(algorithms)
}

// Key identifies a subject digest: the unit a bundle is stored and found under.
type Key struct {
	Algorithm string
	Value     string
}

// NewKey validates and returns a Key. Digests arrive from outside the
// cluster, so nothing builds a prefix from a Key that has not passed this.
func NewKey(algorithm, value string) (Key, error) {
	k := Key{Algorithm: algorithm, Value: value}
	if err := k.Validate(); err != nil {
		return Key{}, err
	}
	return k, nil
}

// Validate checks the algorithm against the allow-list and the value for lowercase hex.
func (k Key) Validate() error {
	if !slices.Contains(algorithms, k.Algorithm) {
		return fmt.Errorf("%w: unsupported algorithm %q (supported: %s)",
			ErrInvalidKey, k.Algorithm, strings.Join(algorithms, ", "))
	}
	if !valuePattern.MatchString(k.Value) {
		return fmt.Errorf("%w: value for %s must be 16-128 lowercase hex characters", ErrInvalidKey, k.Algorithm)
	}
	return nil
}

// String returns the key as <algorithm>:<value>.
func (k Key) String() string {
	return k.Algorithm + ":" + k.Value
}

// Prefix returns the key's prefix, <algorithm>/<value>/. The trailing slash
// stops a short value from matching a longer one when listing.
func (k Key) Prefix() string {
	return k.Algorithm + "/" + k.Value + "/"
}

// ObjectName returns the object name for a bundle with the given digest,
// relative to the store root.
func (k Key) ObjectName(bundleDigest string) string {
	return k.Prefix() + bundleDigest + ObjectSuffix
}

// BundleDigest returns the hex SHA-256 of the stored bytes.
func BundleDigest(bundle []byte) string {
	sum := sha256.Sum256(bundle)
	return hex.EncodeToString(sum[:])
}

// ObjectNameFor returns the object name of a bundle under this key.
func (k Key) ObjectNameFor(bundle []byte) string {
	return k.ObjectName(BundleDigest(bundle))
}

// KeysFromSubjects returns the distinct, valid keys for a statement's
// subjects, sorted. Digest names outside the allow-list (sha1, run_id, ...)
// and malformed values are skipped, so a statement may carry other digests
// without making a write fail. It returns ErrNoSubjects when nothing is usable.
func KeysFromSubjects(subjects []intoto.Subject) ([]Key, error) {
	seen := make(map[Key]struct{})
	var keys []Key
	for _, subject := range subjects {
		for algorithm, value := range subject.Digest {
			k := Key{Algorithm: algorithm, Value: value}
			if k.Validate() != nil {
				continue
			}
			if _, dup := seen[k]; dup {
				continue
			}
			seen[k] = struct{}{}
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return nil, ErrNoSubjects
	}
	slices.SortFunc(keys, func(a, b Key) int { return strings.Compare(a.String(), b.String()) })
	return keys, nil
}

// JoinPrefix returns name under an optional store prefix, using forward slashes.
// A trailing slash on name is kept: listing relies on it.
func JoinPrefix(prefix, name string) string {
	prefix = strings.Trim(prefix, "/")
	if prefix == "" {
		return name
	}
	return prefix + "/" + name
}

// ValidatePrefix rejects store prefixes that could escape the store root or
// produce ambiguous names. An empty prefix is valid.
func ValidatePrefix(prefix string) error {
	if prefix == "" {
		return nil
	}
	if strings.ContainsAny(prefix, "\\\x00") {
		return fmt.Errorf("%w: prefix contains a backslash or NUL", ErrInvalidKey)
	}
	for part := range strings.SplitSeq(strings.Trim(prefix, "/"), "/") {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("%w: prefix has an empty, '.' or '..' segment", ErrInvalidKey)
		}
	}
	return nil
}

// Object is a stored object as read back by an implementation.
type Object struct {
	// Name is the object's key or file name; only its final path element is used.
	Name string
	Data []byte
}

// VerifiedBundles applies the read-side digest check: it keeps only objects
// whose bytes hash to the digest in their name, removes duplicates, and
// reports how many objects it dropped so the caller can count them in a metric.
// The result is ordered by bundle digest so reads are deterministic.
func VerifiedBundles(objects []Object) ([][]byte, int) {
	dropped := 0
	byDigest := make(map[string][]byte, len(objects))
	for _, obj := range objects {
		digest, ok := digestFromName(obj.Name)
		if !ok || len(obj.Data) == 0 || BundleDigest(obj.Data) != digest {
			dropped++
			continue
		}
		byDigest[digest] = obj.Data
	}

	digests := make([]string, 0, len(byDigest))
	for d := range byDigest {
		digests = append(digests, d)
	}
	slices.Sort(digests)

	bundles := make([][]byte, 0, len(digests))
	for _, d := range digests {
		bundles = append(bundles, byDigest[d])
	}
	return bundles, dropped
}

// digestFromName extracts the bundle digest from <bundle-digest>.sigstore.json.
func digestFromName(name string) (string, bool) {
	base := path.Base(strings.ReplaceAll(name, "\\", "/"))
	digest, found := strings.CutSuffix(base, ObjectSuffix)
	if !found || !bundleDigestPattern.MatchString(digest) {
		return "", false
	}
	return digest, true
}

// FilterSubjects returns the subjects with only the given digest names. With no
// names it returns them unchanged. A subject left with no digest is dropped, so
// if nothing remains, Put reports that there is nothing to key by. The input is
// not modified. A writer whose permissions cover only some digest names uses
// this so the other digests on the same statement are never attempted.
func FilterSubjects(subjects []intoto.Subject, algorithms []string) []intoto.Subject {
	if len(algorithms) == 0 {
		return subjects
	}

	filtered := make([]intoto.Subject, 0, len(subjects))
	for _, subject := range subjects {
		digest := make(map[string]string, len(algorithms))
		for _, algorithm := range algorithms {
			if value, ok := subject.Digest[algorithm]; ok {
				digest[algorithm] = value
			}
		}
		if len(digest) > 0 {
			filtered = append(filtered, intoto.Subject{Name: subject.Name, Digest: digest})
		}
	}
	return filtered
}

// CheckPut validates the inputs every Put implementation shares and returns
// the keys to write under.
func CheckPut(bundle []byte, subjects []intoto.Subject, limits Limits) ([]Key, error) {
	if len(bundle) == 0 {
		return nil, ErrEmptyBundle
	}
	if int64(len(bundle)) > limits.WithDefaults().MaxObjectSize {
		return nil, fmt.Errorf("%w: bundle is %d bytes, limit is %d",
			ErrObjectTooLarge, len(bundle), limits.WithDefaults().MaxObjectSize)
	}
	return KeysFromSubjects(subjects)
}
