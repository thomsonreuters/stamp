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
	"errors"
	"sync"
	"time"
)

// Observer receives one event per store operation. The store itself has no
// metrics backend: the embedding application (the policy engine, secpipe)
// implements Observer to feed its own. Implementations must be safe for
// concurrent use and must not block.
//
// The events carry what the design needs to watch: list and read latency,
// objects returned per Get, objects dropped by the digest check, limit errors,
// the rate of writes that found the object already stored (412), and write
// failures.
type Observer interface {
	// ObserveList is called once per prefix listing.
	ObserveList(ListEvent)

	// ObserveRead is called once per object read.
	ObserveRead(ReadEvent)

	// ObserveGet is called once per Get, including Gets that fail.
	ObserveGet(GetEvent)

	// ObserveWrite is called once per subject key written by Put.
	ObserveWrite(WriteEvent)
}

// ListEvent describes one prefix listing.
type ListEvent struct {
	Duration time.Duration

	// Pages is how many list calls the listing took. A filesystem listing is one.
	Pages int

	// Objects is how many objects the listing returned.
	Objects int

	Err error
}

// ReadEvent describes one object read.
type ReadEvent struct {
	Duration time.Duration

	// Bytes is how many bytes were read.
	Bytes int64

	Err error
}

// GetEvent describes one Get.
type GetEvent struct {
	// Key is the subject digest asked for; zero when the key was invalid.
	Key Key

	// Duration is the whole Get: listing, reads and the digest check.
	Duration time.Duration

	// Returned is how many bundles Get returned.
	Returned int

	// Dropped is how many objects the digest check discarded.
	Dropped int

	// Err is the error Get returned. ErrorKind classifies it.
	Err error
}

// WriteOutcome is how one subject-key write ended.
type WriteOutcome string

// Write outcomes.
const (
	// WriteCreated means the object was written.
	WriteCreated WriteOutcome = "created"

	// WriteExisted means the object was already stored and nothing was written.
	// On S3 this is a 412 Precondition Failed.
	WriteExisted WriteOutcome = "existed"

	// WriteFailed means the write returned an error.
	WriteFailed WriteOutcome = "failed"
)

// WriteEvent describes the write of one object under one subject key.
type WriteEvent struct {
	Key      Key
	Duration time.Duration
	Outcome  WriteOutcome

	// Attempts is how many times the write was tried; more than one means S3
	// reported a conflicting concurrent conditional write.
	Attempts int

	// HintsDropped is how many metadata hints the store could not keep with the
	// object. A Put reports it once, on the event of its first key, not on every
	// key, so summing events counts each dropped hint once.
	HintsDropped int

	Err error
}

// Error kinds returned by ErrorKind.
const (
	ErrorKindNone           = ""
	ErrorKindInvalidKey     = "invalid_key"
	ErrorKindTooManyObjects = "too_many_objects"
	ErrorKindObjectTooLarge = "object_too_large"
	ErrorKindEmptyBundle    = "empty_bundle"
	ErrorKindNoSubjects     = "no_subjects"
	ErrorKindUnsafePath     = "unsafe_path"
	ErrorKindCanceled       = "canceled"
	ErrorKindOther          = "other"
)

// ErrorKind classifies a store error into a small fixed set, for use as a
// metric label. It returns ErrorKindNone for a nil error.
func ErrorKind(err error) string {
	switch {
	case err == nil:
		return ErrorKindNone
	case errors.Is(err, ErrInvalidKey):
		return ErrorKindInvalidKey
	case errors.Is(err, ErrTooManyObjects):
		return ErrorKindTooManyObjects
	case errors.Is(err, ErrObjectTooLarge):
		return ErrorKindObjectTooLarge
	case errors.Is(err, ErrEmptyBundle):
		return ErrorKindEmptyBundle
	case errors.Is(err, ErrNoSubjects):
		return ErrorKindNoSubjects
	case errors.Is(err, ErrUnsafePath):
		return ErrorKindUnsafePath
	case isCanceled(err):
		return ErrorKindCanceled
	default:
		return ErrorKindOther
	}
}

// IsLimitError reports whether err is one of the read-limit errors, which the
// design wants alerts on: junk under a digest makes reads fail.
func IsLimitError(err error) bool {
	return errors.Is(err, ErrTooManyObjects) || errors.Is(err, ErrObjectTooLarge)
}

// getResult is what one Get produced, kept so it can be reported to an Observer
// whether or not the Get succeeded.
type getResult struct {
	key     Key
	bundles [][]byte
	dropped int
}

// reportGet sends a finished Get to obs.
func reportGet(obs Observer, start time.Time, res getResult, err error) {
	obs.ObserveGet(GetEvent{
		Key: res.key, Duration: time.Since(start), Returned: len(res.bundles), Dropped: res.dropped, Err: err,
	})
}

// nopObserver discards every event.
type nopObserver struct{}

func (nopObserver) ObserveList(ListEvent)   {}
func (nopObserver) ObserveRead(ReadEvent)   {}
func (nopObserver) ObserveGet(GetEvent)     {}
func (nopObserver) ObserveWrite(WriteEvent) {}

// observerOrNop returns o, or an Observer that discards events when o is nil.
func observerOrNop(o Observer) Observer {
	if o == nil {
		return nopObserver{}
	}
	return o
}

// Latency summarizes a series of durations.
type Latency struct {
	Count int64
	Total time.Duration
	Max   time.Duration
}

// Mean returns the average duration, or zero when nothing was observed.
func (l Latency) Mean() time.Duration {
	if l.Count == 0 {
		return 0
	}
	return l.Total / time.Duration(l.Count)
}

// plus returns l with one more duration counted.
func (l Latency) plus(d time.Duration) Latency {
	return Latency{Count: l.Count + 1, Total: l.Total + d, Max: max(l.Max, d)}
}

// Counters is an Observer that keeps running totals in memory. Use it where
// there is no metrics backend, such as the CLI or a test, or to read totals
// out of a long-running process. It is safe for concurrent use.
type Counters struct {
	mu   sync.Mutex
	snap Snapshot
}

var _ Observer = (*Counters)(nil)

// Snapshot is a copy of the totals a Counters holds.
type Snapshot struct {
	List Latency
	Read Latency
	Get  Latency

	ListPages int64
	ListErrs  int64
	ReadErrs  int64

	Gets            int64
	GetErrors       int64
	LimitErrors     int64
	InvalidKeys     int64
	ObjectsReturned int64
	ObjectsDropped  int64

	WritesCreated int64
	WritesExisted int64
	WritesFailed  int64

	// WriteRetries counts attempts beyond the first, across all writes.
	WriteRetries int64

	// HintsDropped counts metadata hints that could not be stored with an
	// object, such as a predicate type too long for S3's metadata limit.
	HintsDropped int64
}

// ExistedRate is the share of successful writes that found the object already
// stored (S3's 412 rate). It is zero when nothing was written.
func (s Snapshot) ExistedRate() float64 {
	ok := s.WritesCreated + s.WritesExisted
	if ok == 0 {
		return 0
	}
	return float64(s.WritesExisted) / float64(ok)
}

// Snapshot returns a copy of the current totals.
func (c *Counters) Snapshot() Snapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.snap
}

// ObserveList implements Observer.
func (c *Counters) ObserveList(e ListEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snap.List = c.snap.List.plus(e.Duration)
	c.snap.ListPages += int64(e.Pages)
	if e.Err != nil {
		c.snap.ListErrs++
	}
}

// ObserveRead implements Observer.
func (c *Counters) ObserveRead(e ReadEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snap.Read = c.snap.Read.plus(e.Duration)
	if e.Err != nil {
		c.snap.ReadErrs++
	}
}

// ObserveGet implements Observer.
func (c *Counters) ObserveGet(e GetEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.snap.Get = c.snap.Get.plus(e.Duration)
	c.snap.Gets++
	c.snap.ObjectsReturned += int64(e.Returned)
	c.snap.ObjectsDropped += int64(e.Dropped)
	if e.Err == nil {
		return
	}
	c.snap.GetErrors++
	if IsLimitError(e.Err) {
		c.snap.LimitErrors++
	}
	if errors.Is(e.Err, ErrInvalidKey) {
		c.snap.InvalidKeys++
	}
}

// ObserveWrite implements Observer.
func (c *Counters) ObserveWrite(e WriteEvent) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch e.Outcome {
	case WriteCreated:
		c.snap.WritesCreated++
	case WriteExisted:
		c.snap.WritesExisted++
	case WriteFailed:
		c.snap.WritesFailed++
	}
	if e.Attempts > 1 {
		c.snap.WriteRetries += int64(e.Attempts - 1)
	}
	c.snap.HintsDropped += int64(e.HintsDropped)
}
