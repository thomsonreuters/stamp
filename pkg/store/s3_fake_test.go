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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/thomsonreuters/stamp/pkg/intoto"
	"github.com/thomsonreuters/stamp/pkg/store"
)

// hangLimit is how long a hanging fake waits for the context before giving up. It
// only matters when the store under test ignores its timeout: the test then
// fails with a clear message in seconds instead of hanging until go test's own
// timeout.
const hangLimit = 5 * time.Second

// shortTimeout is a store timeout that is real but small. A test that needs a
// timeout to fire makes the fake hang, so the timeout is the only way out, and
// does not depend on how fine the platform's timers are.
const shortTimeout = 50 * time.Millisecond

// waitForContext blocks until ctx ends when the fake is set to hang, and returns
// the context's error. Otherwise it does nothing.
func (f *fakeS3) waitForContext(ctx context.Context) error {
	if !f.hang {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(hangLimit):
		return errors.New("fake S3: the store did not apply its timeout")
	}
}

// apiError builds an error shaped like the SDK's: an HTTP response error
// wrapping a smithy API error.
func apiError(status int, code string) error {
	return &awshttp.ResponseError{
		ResponseError: &smithyhttp.ResponseError{
			Response: &smithyhttp.Response{Response: &http.Response{StatusCode: status}},
			Err:      &smithy.GenericAPIError{Code: code, Message: code},
		},
		RequestID: "fake-request",
	}
}

// fakeS3 is an in-memory S3 bucket implementing store.S3API. It enforces
// If-None-Match: * and the SHA-256 checksum, pages listings, and can inject
// failures.
type fakeS3 struct {
	mu       sync.Mutex
	objects  map[string][]byte
	pageSize int

	puts      []*s3.PutObjectInput
	listCalls int

	// Failure and behaviour hooks; all optional.
	putErr    func(key string, attempt int) error
	listErr   error
	getErr    error
	headErr   error
	getBytes  func(key string, stored []byte) []byte
	noToken   bool
	putAttemp map[string]int

	// hang makes every request wait for its context to end, as a request that
	// never completes would. Tests use it to check that the store applies its timeout.
	hang bool
}

func newFakeS3() *fakeS3 {
	return &fakeS3{objects: make(map[string][]byte), pageSize: 2, putAttemp: make(map[string]int)}
}

func (f *fakeS3) PutObject(ctx context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := f.waitForContext(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	key := aws.ToString(in.Key)
	f.putAttemp[key]++
	if f.putErr != nil {
		if err := f.putErr(key, f.putAttemp[key]); err != nil {
			return nil, err
		}
	}

	body, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	if want := base64.StdEncoding.EncodeToString(sum[:]); aws.ToString(in.ChecksumSHA256) != want {
		return nil, apiError(http.StatusBadRequest, "BadDigest")
	}
	f.puts = append(f.puts, in)

	if _, exists := f.objects[key]; exists && aws.ToString(in.IfNoneMatch) == "*" {
		return nil, apiError(http.StatusPreconditionFailed, "PreconditionFailed")
	}
	f.objects[key] = body
	return &s3.PutObjectOutput{ETag: aws.String(`"etag-` + strconv.Itoa(len(f.objects)) + `"`)}, nil
}

func (f *fakeS3) GetObject(ctx context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := f.waitForContext(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.getErr != nil {
		return nil, f.getErr
	}
	key := aws.ToString(in.Key)
	data, ok := f.objects[key]
	if !ok {
		return nil, apiError(http.StatusNotFound, "NoSuchKey")
	}
	if f.getBytes != nil {
		data = f.getBytes(key, data)
	}
	return &s3.GetObjectOutput{Body: io.NopCloser(bytes.NewReader(data))}, nil
}

func (f *fakeS3) ListObjectsV2(ctx context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if err := f.waitForContext(ctx); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()

	f.listCalls++
	if f.listErr != nil {
		return nil, f.listErr
	}

	prefix := aws.ToString(in.Prefix)
	var keys []string
	for key := range f.objects {
		if strings.HasPrefix(key, prefix) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)

	start := 0
	if in.ContinuationToken != nil {
		start, _ = strconv.Atoi(*in.ContinuationToken)
	}
	end := min(start+f.pageSize, len(keys))

	out := &s3.ListObjectsV2Output{IsTruncated: aws.Bool(end < len(keys))}
	for _, key := range keys[start:end] {
		out.Contents = append(out.Contents, types.Object{
			Key:  aws.String(key),
			Size: aws.Int64(int64(len(f.objects[key]))),
		})
	}
	if end < len(keys) && !f.noToken {
		out.NextContinuationToken = aws.String(strconv.Itoa(end))
	}
	return out, nil
}

func (f *fakeS3) HeadBucket(ctx context.Context, _ *s3.HeadBucketInput, _ ...func(*s3.Options)) (*s3.HeadBucketOutput, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if f.headErr != nil {
		return nil, f.headErr
	}
	return &s3.HeadBucketOutput{}, nil
}

// put stores an object directly, bypassing Put.
func (f *fakeS3) put(key string, data []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[key] = data
}

func (f *fakeS3) keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := make([]string, 0, len(f.objects))
	for key := range f.objects {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

// firstAttemptKey returns the key of any object a write was attempted for.
func (f *fakeS3) firstAttemptKey() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	for key := range f.putAttemp {
		return key
	}
	return ""
}

// eventLog is an Observer that keeps every event.
type eventLog struct {
	mu     sync.Mutex
	lists  []store.ListEvent
	gets   []store.GetEvent
	writes []store.WriteEvent
}

func (e *eventLog) ObserveList(ev store.ListEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lists = append(e.lists, ev)
}

func (e *eventLog) ObserveRead(store.ReadEvent) {}

func (e *eventLog) ObserveGet(ev store.GetEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gets = append(e.gets, ev)
}

func (e *eventLog) ObserveWrite(ev store.WriteEvent) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.writes = append(e.writes, ev)
}

// multiObserver fans events out to several observers.
type multiObserver []store.Observer

func (m multiObserver) ObserveList(e store.ListEvent) {
	for _, o := range m {
		o.ObserveList(e)
	}
}

func (m multiObserver) ObserveRead(e store.ReadEvent) {
	for _, o := range m {
		o.ObserveRead(e)
	}
}

func (m multiObserver) ObserveGet(e store.GetEvent) {
	for _, o := range m {
		o.ObserveGet(e)
	}
}

func (m multiObserver) ObserveWrite(e store.WriteEvent) {
	for _, o := range m {
		o.ObserveWrite(e)
	}
}

func multiSubjects() []intoto.Subject {
	return []intoto.Subject{{Digest: map[string]string{
		"gitCommit": "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
		"gitTree":   "7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e",
	}}}
}

func writeFile(path string, data []byte) error { return os.WriteFile(path, data, 0o644) }
