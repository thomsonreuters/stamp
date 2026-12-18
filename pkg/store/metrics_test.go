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
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/store"
)

func TestErrorKind(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{nil, store.ErrorKindNone},
		{store.ErrInvalidKey, store.ErrorKindInvalidKey},
		{fmt.Errorf("wrapped: %w", store.ErrTooManyObjects), store.ErrorKindTooManyObjects},
		{store.ErrObjectTooLarge, store.ErrorKindObjectTooLarge},
		{store.ErrEmptyBundle, store.ErrorKindEmptyBundle},
		{store.ErrNoSubjects, store.ErrorKindNoSubjects},
		{store.ErrUnsafePath, store.ErrorKindUnsafePath},
		{fmt.Errorf("write sha256:ab: %w", store.ErrUnsafePath), store.ErrorKindUnsafePath},
		{context.Canceled, store.ErrorKindCanceled},
		{fmt.Errorf("read: %w", context.DeadlineExceeded), store.ErrorKindCanceled},
		{errors.New("boom"), store.ErrorKindOther},
		{apiError(http.StatusForbidden, "AccessDenied"), store.ErrorKindOther},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, store.ErrorKind(tt.err), "%v", tt.err)
	}
}

func TestIsLimitError(t *testing.T) {
	assert.True(t, store.IsLimitError(store.ErrTooManyObjects))
	assert.True(t, store.IsLimitError(fmt.Errorf("x: %w", store.ErrObjectTooLarge)))
	assert.False(t, store.IsLimitError(store.ErrInvalidKey))
	assert.False(t, store.IsLimitError(nil))
}

func TestLatency_Mean(t *testing.T) {
	assert.Zero(t, store.Latency{}.Mean())
	assert.Equal(t, 2*time.Second, store.Latency{Count: 2, Total: 4 * time.Second}.Mean())
}

func TestSnapshot_ExistedRate(t *testing.T) {
	assert.Zero(t, store.Snapshot{}.ExistedRate())
	assert.Zero(t, store.Snapshot{WritesFailed: 5}.ExistedRate(), "failures are not in the rate")
	assert.InDelta(t, 0.25, store.Snapshot{WritesCreated: 3, WritesExisted: 1}.ExistedRate(), 0.0001)
}

func TestCounters_Aggregates(t *testing.T) {
	c := &store.Counters{}
	c.ObserveList(store.ListEvent{Duration: time.Second, Pages: 3, Objects: 5})
	c.ObserveList(store.ListEvent{Duration: 3 * time.Second, Pages: 1, Err: errors.New("x")})
	c.ObserveRead(store.ReadEvent{Duration: time.Second, Bytes: 10})
	c.ObserveRead(store.ReadEvent{Err: errors.New("x")})
	c.ObserveGet(store.GetEvent{Duration: time.Second, Returned: 2, Dropped: 1})
	c.ObserveGet(store.GetEvent{Err: store.ErrTooManyObjects})
	c.ObserveGet(store.GetEvent{Err: store.ErrObjectTooLarge})
	c.ObserveGet(store.GetEvent{Err: errors.New("s3 down")})
	c.ObserveWrite(store.WriteEvent{Outcome: store.WriteCreated, Attempts: 1})
	c.ObserveWrite(store.WriteEvent{Outcome: store.WriteCreated, Attempts: 3})
	c.ObserveWrite(store.WriteEvent{Outcome: store.WriteExisted, Attempts: 1})
	c.ObserveWrite(store.WriteEvent{Outcome: store.WriteFailed, Attempts: 2})

	snap := c.Snapshot()

	assert.EqualValues(t, 2, snap.List.Count)
	assert.Equal(t, 3*time.Second, snap.List.Max)
	assert.Equal(t, 2*time.Second, snap.List.Mean())
	assert.EqualValues(t, 4, snap.ListPages)
	assert.EqualValues(t, 1, snap.ListErrs)
	assert.EqualValues(t, 1, snap.ReadErrs)
	assert.EqualValues(t, 4, snap.Gets)
	assert.EqualValues(t, 3, snap.GetErrors)
	assert.EqualValues(t, 2, snap.LimitErrors)
	assert.EqualValues(t, 2, snap.ObjectsReturned)
	assert.EqualValues(t, 1, snap.ObjectsDropped)
	assert.EqualValues(t, 2, snap.WritesCreated)
	assert.EqualValues(t, 1, snap.WritesExisted)
	assert.EqualValues(t, 1, snap.WritesFailed)
	assert.EqualValues(t, 3, snap.WriteRetries, "attempts beyond the first: 2 + 1")
}

func TestCounters_SnapshotIsACopyAndConcurrencySafe(t *testing.T) {
	c := &store.Counters{}
	before := c.Snapshot()

	var wg sync.WaitGroup
	for range 50 {
		wg.Go(func() {
			c.ObserveWrite(store.WriteEvent{Outcome: store.WriteCreated, Attempts: 1})
			_ = c.Snapshot()
		})
	}
	wg.Wait()

	assert.Zero(t, before.WritesCreated, "an earlier snapshot must not change")
	assert.EqualValues(t, 50, c.Snapshot().WritesCreated)
}

func TestStores_WorkWithoutAnObserver(t *testing.T) {
	s := newS3Store(t, newFakeS3(), store.S3Config{})

	_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())
	require.NoError(t, err)
	got, err := s.Get(t.Context(), "sha256", imageValue)

	require.NoError(t, err)
	assert.Len(t, got, 1)
}

func TestS3Store_ObservesRetriesAndFailures(t *testing.T) {
	t.Run("conflict retries are counted", func(t *testing.T) {
		fake := newFakeS3()
		fake.putErr = func(_ string, attempt int) error {
			if attempt < 3 {
				return apiError(http.StatusConflict, "ConditionalRequestConflict")
			}
			return nil
		}
		counters := &store.Counters{}
		s := newS3Store(t, fake, store.S3Config{Observer: counters})

		_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())

		require.NoError(t, err)
		snap := counters.Snapshot()
		assert.EqualValues(t, 1, snap.WritesCreated)
		assert.EqualValues(t, 2, snap.WriteRetries)
	})

	t.Run("a failed write is reported with its error", func(t *testing.T) {
		fake := newFakeS3()
		fake.putErr = func(string, int) error { return apiError(http.StatusForbidden, "AccessDenied") }
		rec := &eventLog{}
		s := newS3Store(t, fake, store.S3Config{Observer: rec})

		_, err := s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())

		require.Error(t, err)
		require.Len(t, rec.writes, 1)
		assert.Equal(t, store.WriteFailed, rec.writes[0].Outcome)
		require.Error(t, rec.writes[0].Err)
		assert.Equal(t, store.ErrorKindOther, store.ErrorKind(rec.writes[0].Err))
	})

	t.Run("a partial multi-subject write reports each key", func(t *testing.T) {
		fake := newFakeS3()
		fake.putErr = func(key string, _ int) error {
			if len(key) >= 8 && key[:8] == "gitTree/" {
				return apiError(http.StatusInternalServerError, "InternalError")
			}
			return nil
		}
		counters := &store.Counters{}
		s := newS3Store(t, fake, store.S3Config{Observer: counters})

		_, err := s.Put(t.Context(), []byte(`{"n":1}`), multiSubjects())

		require.Error(t, err)
		snap := counters.Snapshot()
		assert.EqualValues(t, 1, snap.WritesCreated, "gitCommit sorts first and succeeds")
		assert.EqualValues(t, 1, snap.WritesFailed)
	})
}

func TestS3Store_ObservesPagesAndReadErrors(t *testing.T) {
	fake := newFakeS3()
	fake.pageSize = 2
	rec := &eventLog{}
	counters := &store.Counters{}
	s := newS3Store(t, fake, store.S3Config{Observer: multiObserver{rec, counters}})
	for _, n := range []string{"a", "b", "c", "d", "e"} {
		_, err := s.Put(t.Context(), []byte(`{"n":"`+n+`"}`), imageSubject())
		require.NoError(t, err)
	}

	_, err := s.Get(t.Context(), "sha256", imageValue)
	require.NoError(t, err)
	require.Len(t, rec.lists, 1)
	assert.Equal(t, 3, rec.lists[0].Pages)
	assert.Equal(t, 5, rec.lists[0].Objects)

	fake.getErr = apiError(http.StatusInternalServerError, "InternalError")
	_, err = s.Get(t.Context(), "sha256", imageValue)

	require.Error(t, err)
	snap := counters.Snapshot()
	assert.Equal(t, int64(2), snap.Gets)
	assert.Equal(t, int64(1), snap.GetErrors)
	assert.Positive(t, snap.ReadErrs, "failed reads are counted")
}

func TestS3Store_ObservesListFailure(t *testing.T) {
	fake := newFakeS3()
	fake.listErr = apiError(http.StatusForbidden, "AccessDenied")
	counters := &store.Counters{}
	s := newS3Store(t, fake, store.S3Config{Observer: counters})

	_, err := s.Get(t.Context(), "sha256", imageValue)

	require.Error(t, err)
	snap := counters.Snapshot()
	assert.EqualValues(t, 1, snap.ListErrs)
	assert.EqualValues(t, 1, snap.GetErrors)
}

func TestS3Store_TimeoutIsClassifiedAsCanceled(t *testing.T) {
	rec := &eventLog{}
	fake := newFakeS3()
	fake.hang = true
	s := newS3Store(t, fake, store.S3Config{Timeout: shortTimeout, Observer: rec})

	_, err := s.Get(t.Context(), "sha256", imageValue)

	require.Error(t, err)
	require.Len(t, rec.gets, 1)
	assert.Equal(t, store.ErrorKindCanceled, store.ErrorKind(rec.gets[0].Err))
}

func TestFileStore_ObservesWriteFailure(t *testing.T) {
	root := t.TempDir()
	counters := &store.Counters{}
	s, err := store.NewFileStore(store.FileConfig{Root: root, Observer: counters})
	require.NoError(t, err)
	require.NoError(t, writeFile(root+"/sha256", []byte("a file where the directory should be")))

	_, err = s.Put(t.Context(), []byte(`{"n":1}`), imageSubject())

	require.Error(t, err)
	assert.EqualValues(t, 1, counters.Snapshot().WritesFailed)
}
