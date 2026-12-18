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

//go:build integration

package store_test

import (
	"bytes"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/stretchr/testify/require"
	"github.com/thomsonreuters/stamp/pkg/store"
	"github.com/thomsonreuters/stamp/pkg/store/storetest"
)

// TestS3Store_Contract_Integration runs the contract suite against a real
// S3-compatible bucket. It is skipped unless STAMP_TEST_S3_BUCKET is set.
//
//	STAMP_TEST_S3_BUCKET    bucket to use (required)
//	STAMP_TEST_S3_REGION    bucket region (optional)
//	STAMP_TEST_S3_ENDPOINT  endpoint override, e.g. http://localhost:9000 for MinIO (optional)
//
// Credentials come from the default AWS chain. Run with: go test -tags integration ./pkg/store/
//
// Every run writes under its own random prefix and leaves its objects behind,
// because the suite plants junk on purpose and a bucket with Object Lock
// cannot be cleaned up. Use a dedicated test bucket with a lifecycle rule.
func TestS3Store_Contract_Integration(t *testing.T) {
	bucket := os.Getenv("STAMP_TEST_S3_BUCKET")
	if bucket == "" {
		t.Skip("STAMP_TEST_S3_BUCKET is not set")
	}
	region := os.Getenv("STAMP_TEST_S3_REGION")
	endpoint := os.Getenv("STAMP_TEST_S3_ENDPOINT")

	awsCfg, err := store.LoadAWSConfig(t.Context(), region)
	require.NoError(t, err)
	raw := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
			o.UsePathStyle = true
		}
	})

	runPrefix := fmt.Sprintf("stamp-contract/%d", time.Now().UnixNano())
	var current string

	storetest.Run(t, storetest.Harness{
		New: func(t *testing.T, limits store.Limits, obs store.Observer) store.Store {
			t.Helper()
			current = fmt.Sprintf("%s/%s", runPrefix, t.Name())
			s, openErr := store.OpenS3Store(t.Context(), store.S3Config{
				Bucket:       bucket,
				Region:       region,
				Prefix:       current,
				Endpoint:     endpoint,
				UsePathStyle: endpoint != "",
				Limits:       limits,
				Observer:     obs,
			})
			require.NoError(t, openErr)
			return s
		},
		Inject: func(t *testing.T, _ store.Store, key store.Key, name string, data []byte) {
			t.Helper()
			_, putErr := raw.PutObject(t.Context(), &s3.PutObjectInput{
				Bucket: aws.String(bucket),
				Key:    aws.String(store.JoinPrefix(current, key.Prefix()) + name),
				Body:   bytes.NewReader(data),
			})
			require.NoError(t, putErr)
		},
	})
}
