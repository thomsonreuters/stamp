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
	"time"

	"golang.org/x/sync/errgroup"
)

// DefaultParallelism is how many objects Get reads at once.
const DefaultParallelism = 8

// ObjectInfo is an entry found when listing a prefix.
type ObjectInfo struct {
	// Name is the object's key or path, as passed back to the read function.
	Name string

	// Size is the object's size in bytes.
	Size int64
}

// CheckListing applies the read limits to a prefix listing, before any object
// is read. An error is safer than a partial answer: junk under one digest must
// not hide real evidence.
func CheckListing(prefix string, listing []ObjectInfo, limits Limits) error {
	limits = limits.WithDefaults()
	if len(listing) > limits.MaxObjects {
		return fmt.Errorf("%w: %s holds %d objects, limit is %d",
			ErrTooManyObjects, prefix, len(listing), limits.MaxObjects)
	}
	for _, info := range listing {
		if info.Size > limits.MaxObjectSize {
			return fmt.Errorf("%w: %s is %d bytes, limit is %d",
				ErrObjectTooLarge, info.Name, info.Size, limits.MaxObjectSize)
		}
	}
	return nil
}

// ReadObjects reads every listed object with at most parallelism reads in
// flight. It stops at the first error and returns it. Results keep the order
// of the listing.
func ReadObjects(
	ctx context.Context,
	listing []ObjectInfo,
	parallelism int,
	read func(ctx context.Context, info ObjectInfo) ([]byte, error),
) ([]Object, error) {
	if parallelism <= 0 {
		parallelism = DefaultParallelism
	}

	objects := make([]Object, len(listing))
	group, groupCtx := errgroup.WithContext(ctx)
	group.SetLimit(parallelism)

	for i, info := range listing {
		group.Go(func() error {
			data, err := read(groupCtx, info)
			if err != nil {
				return fmt.Errorf("read %s: %w", info.Name, err)
			}
			objects[i] = Object{Name: info.Name, Data: data}
			return nil
		})
	}

	if err := group.Wait(); err != nil {
		return nil, err
	}
	return objects, nil
}

// isCanceled reports whether err is a context cancellation or deadline.
func isCanceled(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// collectBundles is the part of Get every implementation shares: it applies
// the read limits to the listing, reads the objects (reporting each read to
// obs), and runs the digest check. dropped is how many objects the check
// discarded.
func collectBundles(
	ctx context.Context,
	prefix string,
	listing []ObjectInfo,
	limits Limits,
	parallelism int,
	obs Observer,
	read func(ctx context.Context, info ObjectInfo) ([]byte, error),
) (bundles [][]byte, dropped int, err error) {
	if err = CheckListing(prefix, listing, limits); err != nil {
		return nil, 0, err
	}

	objects, err := ReadObjects(ctx, listing, parallelism, func(ctx context.Context, info ObjectInfo) ([]byte, error) {
		start := time.Now()
		data, readErr := read(ctx, info)
		obs.ObserveRead(ReadEvent{Duration: time.Since(start), Bytes: int64(len(data)), Err: readErr})
		return data, readErr
	})
	if err != nil {
		return nil, 0, err
	}

	bundles, dropped = VerifiedBundles(objects)
	return bundles, dropped, nil
}

// writeOutcome classifies a finished write.
func writeOutcome(existed bool, err error) WriteOutcome {
	switch {
	case err != nil:
		return WriteFailed
	case existed:
		return WriteExisted
	default:
		return WriteCreated
	}
}
