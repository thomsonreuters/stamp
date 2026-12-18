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

package operations

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/config/flags"
	"github.com/thomsonreuters/stamp/pkg/store"
)

// fakeS3 is a small in-memory S3 that the real AWS SDK talks to over HTTP. It
// understands path-style requests: put with If-None-Match, get, list and head.
type fakeS3 struct {
	mu      sync.Mutex
	objects map[string][]byte
	puts    []recordedPut

	// delay makes the server answer slowly, to test timeouts.
	delay time.Duration
}

// recordedPut is what a PUT request carried.
type recordedPut struct {
	Key         string
	IfNoneMatch string
	PredicateTy string
	ContentType string
}

func newFakeS3(t *testing.T) (*fakeS3, string) {
	t.Helper()
	f := &fakeS3{objects: make(map[string][]byte)}
	server := httptest.NewServer(f)
	t.Cleanup(server.Close)

	// Use a host name, not the IP address. The SDK addresses an IP endpoint
	// path-style on its own, which would hide a --path-style that was ignored.
	endpoint := strings.Replace(server.URL, "127.0.0.1", "localhost", 1)

	// Credentials come from the environment, as they do for a real run.
	t.Setenv("AWS_ACCESS_KEY_ID", "test")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test")
	t.Setenv("AWS_REGION", "us-east-1")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	return f, endpoint
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	time.Sleep(f.delay)
	bucketAndKey := strings.TrimPrefix(r.URL.Path, "/")
	bucket, key, _ := strings.Cut(bucketAndKey, "/")

	switch {
	case r.Method == http.MethodHead && key == "":
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodPut:
		f.put(w, r, bucket, key)
	case r.Method == http.MethodGet && key == "" && r.URL.Query().Get("list-type") == "2":
		f.list(w, bucket, r.URL.Query())
	case r.Method == http.MethodGet:
		f.get(w, bucket, key)
	default:
		http.Error(w, "unsupported", http.StatusNotImplemented)
	}
}

func (f *fakeS3) put(w http.ResponseWriter, r *http.Request, bucket, key string) {
	raw, _ := io.ReadAll(r.Body)
	body := raw
	if strings.Contains(r.Header.Get("Content-Encoding"), "aws-chunked") ||
		strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING") {
		body = decodeAWSChunked(raw)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	full := bucket + "/" + key
	f.puts = append(f.puts, recordedPut{
		Key: full, IfNoneMatch: r.Header.Get("If-None-Match"),
		PredicateTy: r.Header.Get("X-Amz-Meta-Predicate-Type"), ContentType: r.Header.Get("Content-Type"),
	})
	if _, exists := f.objects[full]; exists && r.Header.Get("If-None-Match") == "*" {
		writeS3Error(w, http.StatusPreconditionFailed, "PreconditionFailed")
		return
	}
	f.objects[full] = body
	w.Header().Set("ETag", `"etag-`+strconv.Itoa(len(f.objects))+`"`)
	w.WriteHeader(http.StatusOK)
}

func (f *fakeS3) get(w http.ResponseWriter, bucket, key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.objects[bucket+"/"+key]
	if !ok {
		writeS3Error(w, http.StatusNotFound, "NoSuchKey")
		return
	}
	_, _ = w.Write(data)
}

func (f *fakeS3) list(w http.ResponseWriter, bucket string, query url.Values) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := bucket + "/" + query.Get("prefix")
	var keys []string
	for full := range f.objects {
		if strings.HasPrefix(full, prefix) {
			keys = append(keys, full)
		}
	}
	sort.Strings(keys)

	var out bytes.Buffer
	out.WriteString(`<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated>`)
	for _, full := range keys {
		var escaped bytes.Buffer
		_ = xml.EscapeText(&escaped, []byte(strings.TrimPrefix(full, bucket+"/")))
		fmt.Fprintf(&out, "<Contents><Key>%s</Key><Size>%d</Size></Contents>", escaped.String(), len(f.objects[full]))
	}
	fmt.Fprintf(&out, "<Name>%s</Name><KeyCount>%d</KeyCount></ListBucketResult>", bucket, len(keys))
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write(out.Bytes())
}

func writeS3Error(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><Error><Code>%s</Code><Message>%s</Message><RequestId>fake</RequestId></Error>`, code, code)
}

// decodeAWSChunked removes the aws-chunked framing the SDK uses for streaming
// uploads: "<hex size>[;extension]\r\n<data>\r\n", ending with a zero chunk and trailers.
func decodeAWSChunked(raw []byte) []byte {
	var out []byte
	rest := raw
	for {
		line, after, found := bytes.Cut(rest, []byte("\r\n"))
		if !found {
			return out
		}
		sizeText, _, _ := strings.Cut(string(line), ";")
		size, err := strconv.ParseInt(strings.TrimSpace(sizeText), 16, 64)
		if err != nil || size == 0 {
			return out
		}
		if int64(len(after)) < size {
			return out
		}
		out = append(out, after[:size]...)
		rest = bytes.TrimPrefix(after[size:], []byte("\r\n"))
	}
}

func (f *fakeS3) keys() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	keys := make([]string, 0, len(f.objects))
	for k := range f.objects {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func (f *fakeS3) recordedPuts() []recordedPut {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]recordedPut(nil), f.puts...)
}

// s3Flags are the flags a user would give for the fake server.
func s3Flags(endpoint string, extra map[string]any) map[string]any {
	values := map[string]any{
		flags.StoreBucket: "attestations", flags.StoreEndpoint: endpoint, flags.StorePathStyle: true, flags.Insecure: true,
	}
	maps.Copy(values, extra)
	return values
}

func TestStorePut_ToS3_SendsAConditionalWriteWithThePredicateTypeHint(t *testing.T) {
	fake, endpoint := newFakeS3(t)
	bundle := bundleFor(t, gitPred, gitSubject())
	path := writeFile(t, t.TempDir(), "b.json", bundle)
	op, printed := putOp(s3Flags(endpoint, map[string]any{flags.StorePrefix: "team-1"}))

	require.NoError(t, op.Validate([]string{path}))
	require.NoError(t, op.Execute(t.Context(), []string{path}))

	digest := store.BundleDigest(bundle)
	assert.Equal(t, []string{
		"attestations/team-1/gitCommit/" + commitSHA + "/" + digest + ".sigstore.json",
		"attestations/team-1/sha256/" + imageSHA + "/" + digest + ".sigstore.json",
	}, fake.keys())

	puts := fake.recordedPuts()
	require.Len(t, puts, 2)
	for _, p := range puts {
		assert.Equal(t, "*", p.IfNoneMatch, "every write is conditional, so nothing is ever replaced")
		assert.Equal(t, gitPred, p.PredicateTy, "the predicate type travels as object metadata")
		assert.Equal(t, store.ContentType, p.ContentType)
	}
	assert.Equal(t, bundle, fake.objects[fake.keys()[0]], "stored exactly as given")
	assert.Contains(t, op.GetResult().Bundles[0].Objects[0].Location, "s3://attestations/team-1/")
	assert.Contains(t, printed.String(), "2 object(s) written")
}

func TestStorePut_ToS3_AnExistingObjectIsReportedNotReplaced(t *testing.T) {
	fake, endpoint := newFakeS3(t)
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))

	first, _ := putOp(s3Flags(endpoint, nil))
	require.NoError(t, first.Execute(t.Context(), []string{path}))
	before := fake.keys()
	second, printed := putOp(s3Flags(endpoint, nil))

	require.NoError(t, second.Execute(t.Context(), []string{path}), "412 Precondition Failed means already stored")

	for _, obj := range second.GetResult().Bundles[0].Objects {
		assert.True(t, obj.Existed)
	}
	assert.Equal(t, before, fake.keys())
	assert.Contains(t, printed.String(), "0 object(s) written, 2 already stored")
}

func TestStorePut_ToS3_AlgorithmKeepsTheWriteToOnePrefix(t *testing.T) {
	fake, endpoint := newFakeS3(t)
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	op, _ := putOp(s3Flags(endpoint, map[string]any{flags.StorePutAlgorithm: []string{"gitCommit"}}))

	require.NoError(t, op.Execute(t.Context(), []string{path}))

	require.Len(t, fake.keys(), 1)
	assert.Contains(t, fake.keys()[0], "/gitCommit/")
	for _, p := range fake.recordedPuts() {
		assert.NotContains(t, p.Key, "/sha256/", "a write the role may not make is never attempted")
	}
}

func TestStoreGet_FromS3_FindsWhatPutStored(t *testing.T) {
	_, endpoint := newFakeS3(t)
	bundle := bundleFor(t, gitPred, gitSubject())
	path := writeFile(t, t.TempDir(), "b.json", bundle)
	put, _ := putOp(s3Flags(endpoint, nil))
	require.NoError(t, put.Execute(t.Context(), []string{path}))
	out := t.TempDir()
	op, printed := getOp(s3Flags(endpoint, map[string]any{
		flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}, flags.StoreGetOutputDir: out,
	}))

	require.NoError(t, op.Validate())
	require.NoError(t, op.Execute(t.Context()))

	found := op.GetResult().Subjects[0].Bundles
	require.Len(t, found, 1)
	assert.Equal(t, store.BundleDigest(bundle), found[0].BundleDigest)
	assert.Equal(t, gitPred, found[0].PredicateType)
	written, err := os.ReadFile(found[0].File)
	require.NoError(t, err)
	assert.Equal(t, bundle, written, "the bundle comes back byte for byte")
	assert.Contains(t, printed.String(), "s3://attestations")
}

func TestStoreGet_FromS3_NothingStoredIsNotAnError(t *testing.T) {
	_, endpoint := newFakeS3(t)
	op, _ := getOp(s3Flags(endpoint, map[string]any{flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}}))

	require.NoError(t, op.Execute(t.Context()))

	assert.Empty(t, op.GetResult().Subjects[0].Bundles)
}

func TestStoreGet_FromS3_IgnoresAnObjectThatDoesNotMatchItsName(t *testing.T) {
	fake, endpoint := newFakeS3(t)
	path := writeFile(t, t.TempDir(), "b.json", bundleFor(t, gitPred, gitSubject()))
	put, _ := putOp(s3Flags(endpoint, nil))
	require.NoError(t, put.Execute(t.Context(), []string{path}))
	fake.mu.Lock()
	fake.objects["attestations/gitCommit/"+commitSHA+"/"+strings.Repeat("0", 64)+".sigstore.json"] = []byte(`{"junk":true}`)
	fake.mu.Unlock()
	op, printed := getOp(s3Flags(endpoint, map[string]any{flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}}))

	require.NoError(t, op.Execute(t.Context()))

	assert.Len(t, op.GetResult().Subjects[0].Bundles, 1)
	assert.Contains(t, printed.String(), "1 stored object(s) did not match the digest in their name")
}

func TestStoreGet_FromS3_FailsWhenTheBucketCannotBeRead(t *testing.T) {
	_, _ = newFakeS3(t) // only for the AWS credentials it puts in the environment; nothing listens on port 1
	op, _ := getOp(map[string]any{
		flags.StoreBucket: "attestations", flags.StoreEndpoint: "http://127.0.0.1:1", flags.StorePathStyle: true, flags.Insecure: true,
		flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}, flags.Timeout: "2s",
	})

	err := op.Execute(t.Context())

	require.Error(t, err, "a lookup that cannot be answered is an error, never an empty answer")
	assert.Contains(t, err.Error(), "failed to look up gitCommit:"+commitSHA)
	assert.Nil(t, op.GetResult())
}

func TestStoreGet_FromS3_UsesTheGlobalTimeout(t *testing.T) {
	fake, endpoint := newFakeS3(t)
	fake.delay = 2 * time.Second
	op, _ := getOp(s3Flags(endpoint, map[string]any{
		flags.StoreGetSubject: []string{"gitCommit:" + commitSHA}, flags.Timeout: "300ms",
	}))

	start := time.Now()
	err := op.Execute(t.Context())

	require.Error(t, err, "the server answers after the timeout, so the lookup must give up")
	assert.Less(t, time.Since(start), 1500*time.Millisecond, "it gave up at the timeout, not when the server finally answered")
}
