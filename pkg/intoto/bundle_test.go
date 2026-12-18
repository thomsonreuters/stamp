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

package intoto

import (
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// bundleWith builds the JSON of a bundle whose envelope carries payload.
func bundleWith(t *testing.T, payloadType string, payload []byte, encoding *base64.Encoding) []byte {
	t.Helper()
	data, err := json.Marshal(map[string]any{
		"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
		"dsseEnvelope": map[string]any{
			"payloadType": payloadType,
			"payload":     encoding.EncodeToString(payload),
			"signatures":  []any{},
		},
	})
	require.NoError(t, err)
	return data
}

func statementJSON(t *testing.T, subjects ...Subject) []byte {
	t.Helper()
	data, err := json.Marshal(Statement{
		Type: StatementType, Subject: subjects, PredicateType: "https://example.com/predicate/v1",
		Predicate: map[string]any{"k": "v"},
	})
	require.NoError(t, err)
	return data
}

func TestStatementFromBundleJSON(t *testing.T) {
	subjects := []Subject{
		{Name: "git+https://example.com/r@abc", Digest: map[string]string{"gitCommit": "abc", "sha1": "abc"}},
		{Name: "image", Digest: map[string]string{"sha256": "def"}},
	}

	got, err := StatementFromBundleJSON(bundleWith(t, PayloadType, statementJSON(t, subjects...), base64.StdEncoding))

	require.NoError(t, err)
	assert.Equal(t, "https://example.com/predicate/v1", got.PredicateType)
	assert.Equal(t, subjects, got.Subject, "the subjects come back exactly as carried")
}

func TestStatementFromBundleJSON_AcceptsTheBase64VariantsDSSEToolsProduce(t *testing.T) {
	// A payload whose base64 needs padding and uses characters that differ between alphabets.
	payload := statementJSON(t, Subject{Name: "n??>", Digest: map[string]string{"sha256": "aa"}})

	for name, encoding := range map[string]*base64.Encoding{
		"standard":         base64.StdEncoding,
		"standard, no pad": base64.RawStdEncoding,
		"url-safe":         base64.URLEncoding,
		"url-safe, no pad": base64.RawURLEncoding,
	} {
		got, err := StatementFromBundleJSON(bundleWith(t, PayloadType, payload, encoding))

		require.NoError(t, err, name)
		assert.Equal(t, "n??>", got.Subject[0].Name, name)
	}
}

func TestStatementFromBundleJSON_RejectsWhatIsNotAnInTotoAttestation(t *testing.T) {
	valid := statementJSON(t, Subject{Name: "n", Digest: map[string]string{"sha256": "aa"}})

	tests := []struct {
		name    string
		data    []byte
		wantErr error
		wantMsg string
	}{
		{"not JSON", []byte("not json"), nil, "not valid JSON"},
		{"empty input", nil, nil, "not valid JSON"},
		{"a bundle that signs a message, with no envelope", []byte(`{"messageSignature":{"signature":"AA=="}}`), ErrNotAnAttestationBundle, ""},
		{"an empty object", []byte(`{}`), ErrNotAnAttestationBundle, ""},
		{"a null envelope", []byte(`{"dsseEnvelope":null}`), ErrNotAnAttestationBundle, ""},
		{"another payload type", bundleWith(t, "text/plain", valid, base64.StdEncoding), ErrUnexpectedPayloadType, ""},
		{"no payload type", bundleWith(t, "", valid, base64.StdEncoding), ErrUnexpectedPayloadType, ""},
		{
			"a payload that is not base64",
			[]byte(`{"dsseEnvelope":{"payloadType":"application/vnd.in-toto+json","payload":"!!not base64!!"}}`),
			nil,
			"not valid base64",
		},
		{"a payload that is not JSON", bundleWith(t, PayloadType, []byte("plain text"), base64.StdEncoding), nil, "not a valid statement"},
		{"a statement with no subject", bundleWith(t, PayloadType, statementJSON(t), base64.StdEncoding), ErrNoSubjects, ""},
		{"a statement that is an empty object", bundleWith(t, PayloadType, []byte(`{}`), base64.StdEncoding), ErrNoSubjects, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := StatementFromBundleJSON(tt.data)

			require.Error(t, err)
			assert.Nil(t, got)
			if tt.wantErr != nil {
				require.ErrorIs(t, err, tt.wantErr)
			}
			if tt.wantMsg != "" {
				assert.Contains(t, err.Error(), tt.wantMsg)
			}
		})
	}
}
