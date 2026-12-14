// Copyright 2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package cmd

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

// An account rotation request asks the operator to change the principal key of
// an account. The owner of the account writes it and the operator applies it.
//
// The request is a wire format: an operator service must read the same token.
// All code that writes or reads the format is in this file. The jwt library is
// the better home for it.
//
// The request is a generic JWT:
//
//	sub                   the account ID, which does not change
//	exp                   the time after which the operator must refuse it
//	nats.type             "account_rotation_request"
//	nats.rotation_version 1
//	nats.from_principal   the ID of the principal key to replace
//	nats.to_public_key    the full public key of the new principal
//
// The principal key to replace signs the request. That signature proves that
// the owner of the account wants the change. If that key is lost, the new key
// signs the request. That signature proves only that the sender has the new
// key, so the operator must identify the sender by other means.
//
// An account claim signed by the old key cannot carry the request, because jwt
// does not let a classical key sign a claim that has a post-quantum key.
const (
	rotationRequestType    = "account_rotation_request"
	rotationRequestVersion = 1

	rotationVersionField = "rotation_version"
	rotationFromField    = "from_principal"
	rotationToField      = "to_public_key"
)

// encodeRotationRequest writes a request to replace the principal key of ac
// with newPub. signer is the principal key of ac, or the new key if the
// principal key is lost.
func encodeRotationRequest(ac *jwt.AccountClaims, newPub string, expires int64, signer nkeys.KeyPair) (string, error) {
	gc := jwt.NewGenericClaims(ac.Subject)
	gc.Name = ac.Name
	gc.Expires = expires
	gc.Data["type"] = rotationRequestType
	gc.Data[rotationVersionField] = rotationRequestVersion
	gc.Data[rotationFromField] = ac.PrincipalID()
	gc.Data[rotationToField] = newPub
	return gc.Encode(signer)
}

// verifyRotationRequest checks a request against ac, the account claim that
// the operator has. It returns the new public key. byPrincipal is true if the
// principal key of ac signed the request. It is false if the new key signed
// it, and then the request does not prove who sent it.
func verifyRotationRequest(token string, ac *jwt.AccountClaims, now time.Time) (newPub string, byPrincipal bool, err error) {
	ut, err := jwt.ParseGenericUnverified(strings.TrimSpace(token))
	if err != nil {
		return "", false, fmt.Errorf("not an account rotation request: %w", err)
	}
	gc, ok := ut.UnverifiedClaims().(*jwt.GenericClaims)
	if !ok {
		return "", false, errors.New("not an account rotation request")
	}
	if t, _ := gc.Data["type"].(string); t != rotationRequestType {
		return "", false, errors.New("not an account rotation request")
	}
	// json decodes a number as float64
	if v, _ := gc.Data[rotationVersionField].(float64); v != rotationRequestVersion {
		return "", false, fmt.Errorf("account rotation request version %v is not supported", gc.Data[rotationVersionField])
	}
	if gc.Subject != ac.Subject {
		return "", false, fmt.Errorf("rotation request is for account %q, not for %q (%s)", gc.Subject, ac.Name, ac.Subject)
	}
	principalID := ac.PrincipalID()
	if from, _ := gc.Data[rotationFromField].(string); from != principalID {
		return "", false, fmt.Errorf("rotation request replaces principal key %q, but the principal key of account %q is %q", from, ac.Name, principalID)
	}
	newPub, _ = gc.Data[rotationToField].(string)
	if !nkeys.IsValidPublicAccountKey(newPub) {
		return "", false, errors.New("rotation request does not hold a valid account public key")
	}
	newID, err := nkeys.IDFromPublicKey(newPub)
	if err != nil {
		return "", false, err
	}
	if gc.Expires == 0 {
		return "", false, errors.New("rotation request has no expiry")
	}
	if now.Unix() >= gc.Expires {
		return "", false, fmt.Errorf("rotation request expired at %s", time.Unix(gc.Expires, 0).UTC().Format(time.RFC3339))
	}

	var key string
	switch gc.Issuer {
	case principalID:
		key, byPrincipal = ac.PrincipalPublicKey(), true
	case newID:
		key = newPub
	default:
		return "", false, fmt.Errorf("rotation request is signed by %q: only the principal key %q or the new key can sign it, and a signing key cannot change the principal key", gc.Issuer, principalID)
	}
	if _, err := ut.VerifyWithKey(key); err != nil {
		return "", false, fmt.Errorf("rotation request signature is not valid: %w", err)
	}
	return newPub, byPrincipal, nil
}
