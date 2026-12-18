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
	"errors"
	"fmt"
)

// Errors returned when a Sigstore bundle does not hold an in-toto statement.
var (
	// ErrNotAnAttestationBundle is returned when a bundle has no DSSE envelope,
	// for example a bundle that signs a plain message.
	ErrNotAnAttestationBundle = errors.New("bundle does not contain a DSSE envelope")

	// ErrUnexpectedPayloadType is returned when the envelope does not carry an in-toto statement.
	ErrUnexpectedPayloadType = errors.New("envelope payload is not an in-toto statement")
)

// bundleEnvelope is the part of a Sigstore bundle this package reads. A bundle
// is JSON with a dsseEnvelope whose payload is the base64 of the statement.
type bundleEnvelope struct {
	DSSEEnvelope *struct {
		PayloadType string `json:"payloadType"`
		Payload     string `json:"payload"`
	} `json:"dsseEnvelope"`
}

// StatementFromBundleJSON reads the in-toto statement out of a serialized
// Sigstore bundle. It does not verify the signature: a caller that needs to
// trust the statement must verify the bundle first.
//
// It returns the statement exactly as the bundle carries it, and fails if the
// bundle is not an in-toto attestation or the statement has no subject.
func StatementFromBundleJSON(data []byte) (*Statement, error) {
	var bundle bundleEnvelope
	if err := json.Unmarshal(data, &bundle); err != nil {
		return nil, fmt.Errorf("bundle is not valid JSON: %w", err)
	}
	if bundle.DSSEEnvelope == nil {
		return nil, ErrNotAnAttestationBundle
	}
	if bundle.DSSEEnvelope.PayloadType != PayloadType {
		return nil, fmt.Errorf("%w: payload type is %q, want %q",
			ErrUnexpectedPayloadType, bundle.DSSEEnvelope.PayloadType, PayloadType)
	}

	payload, err := decodeBase64(bundle.DSSEEnvelope.Payload)
	if err != nil {
		return nil, fmt.Errorf("envelope payload is not valid base64: %w", err)
	}

	var statement Statement
	if err := json.Unmarshal(payload, &statement); err != nil {
		return nil, fmt.Errorf("envelope payload is not a valid statement: %w", err)
	}
	if len(statement.Subject) == 0 {
		return nil, ErrNoSubjects
	}
	return &statement, nil
}

// decodeBase64 accepts the base64 variants DSSE implementations produce:
// standard or URL-safe alphabet, with or without padding.
func decodeBase64(s string) ([]byte, error) {
	var firstErr error
	for _, encoding := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		data, err := encoding.DecodeString(s)
		if err == nil {
			return data, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	return nil, firstErr
}
