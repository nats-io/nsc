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
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

// An account ID change request asks a third-party operator to replace the
// identity key of an account. All code that writes or reads the format is in
// this file.
//
// It is two nested generic JWTs that share one validity window (nbf, exp):
//
//	envelope, signed by the account's current identity key
//	  sub               the account ID
//	  aud               the operator ID
//	  nats.type         "account_id_change_envelope"
//	  nats.request_jwt  the request token
//
//	request, signed by the new identity key
//	  sub, aud          the same as the envelope's
//	  nats.type         "account_id_change_request"
//	  nats.public_key   the new identity's public key; its ID is iss
//	  nats.signing_key  the new signing key's public key
//	  nats.signing_key_sig
//	                    unpadded base64url of the new signing key's signature
//	                    over the utf-8 bytes of iss
//
// The fingerprint of a request is its jwtFingerprint: the lowercase hex sha-256
// of the token with surrounding white space trimmed.
const (
	idChangeEnvelopeType = "account_id_change_envelope"
	idChangeRequestType  = "account_id_change_request"

	idChangeRequestJWTField    = "request_jwt"
	idChangePublicKeyField     = "public_key"
	idChangeSigningKeyField    = "signing_key"
	idChangeSigningKeySigField = "signing_key_sig"

	defaultIDChangeMaxAge    = 24 * time.Hour
	defaultIDChangeClockSkew = 2 * time.Minute
)

// fields the jwt library or the format set in nats; anything else is refused
var (
	idChangeEnvelopeFields = []string{"type", "version", idChangeRequestJWTField}
	idChangeRequestFields  = []string{"type", "version", idChangePublicKeyField, idChangeSigningKeyField, idChangeSigningKeySigField}
)

var errNotIDChangeRequest = errors.New("not an account id change request")

// idChangeRequest is what a verified request asks for.
type idChangeRequest struct {
	OldID        string
	NewPublicKey string
	NewID        string
	SigningKey   string
	SigningKeyID string
}

// encodeIDChangeRequest writes a request to change the identity of account
// accountID from current to newIdentity, adding newSK as a signing key. The
// request is signed first, then the envelope.
func encodeIDChangeRequest(accountID, operatorID string, nbf, exp int64, current, newIdentity, newSK nkeys.KeyPair) (string, error) {
	claims := func(typ string) *jwt.GenericClaims {
		gc := jwt.NewGenericClaims(accountID)
		gc.Audience = operatorID
		gc.NotBefore = nbf
		gc.Expires = exp
		gc.Data["type"] = typ
		return gc
	}
	newPub, err := newIdentity.PublicKey()
	if err != nil {
		return "", err
	}
	newID, err := newIdentity.ID()
	if err != nil {
		return "", err
	}
	skPub, err := newSK.PublicKey()
	if err != nil {
		return "", err
	}
	sig, err := newSK.Sign([]byte(newID))
	if err != nil {
		return "", err
	}
	req := claims(idChangeRequestType)
	req.Data[idChangePublicKeyField] = newPub
	req.Data[idChangeSigningKeyField] = skPub
	req.Data[idChangeSigningKeySigField] = base64.RawURLEncoding.EncodeToString(sig)
	request, err := req.Encode(newIdentity)
	if err != nil {
		return "", err
	}
	env := claims(idChangeEnvelopeType)
	env.Data[idChangeRequestJWTField] = request
	return env.Encode(current)
}

// idChangeCheck holds what the operator checks a request against.
type idChangeCheck struct {
	// OperatorID is the ID of the operator as the store has it.
	OperatorID string
	// Fingerprint, when set, must equal the fingerprint of the token.
	Fingerprint string
	Now         time.Time
	MaxAge      time.Duration
	ClockSkew   time.Duration
}

// peekIDChangeRequest reads, without verifying anything, the account and the
// change a request asks for, to show it before it is checked. accountID is
// empty if token is not a request.
func peekIDChangeRequest(token string) (accountID, from, to string) {
	ut, err := jwt.ParseGenericUnverified(strings.TrimSpace(token))
	if err != nil {
		return "", "", ""
	}
	gc, typ := idChangeType(ut)
	if typ != idChangeEnvelopeType {
		return "", "", ""
	}
	if inner, ok := gc.Data[idChangeRequestJWTField].(string); ok {
		if rt, err := jwt.ParseGenericUnverified(inner); err == nil {
			to = rt.Issuer()
		}
	}
	return gc.Subject, gc.Issuer, to
}

// idChangeType returns the claims of a token parsed as generic, and their
// nats.type. jwt reports every type it doesn't know as generic.
func idChangeType(ut *jwt.UnverifiedToken) (*jwt.GenericClaims, string) {
	gc := ut.UnverifiedClaims().(*jwt.GenericClaims)
	t, _ := gc.Data["type"].(string)
	return gc, t
}

func onlyFields(what string, data map[string]interface{}, allowed []string) error {
	for k := range data {
		if !slices.Contains(allowed, k) {
			return fmt.Errorf("%s has an unexpected field %q", what, k)
		}
	}
	return nil
}

// isPQAccountKey reports whether k is a post-quantum account public key.
func isPQAccountKey(k string) bool {
	return nkeys.IsValidPublicAccountKey(k) && nkeys.Algorithm(k).IsPostQuantum()
}

// verify checks token as the operator, for the stored account ac, and returns
// the request.
func (c idChangeCheck) verify(token string, ac *jwt.AccountClaims) (*idChangeRequest, error) {
	token = strings.TrimSpace(token)
	if fp := jwtFingerprint(token); c.Fingerprint != "" && !strings.EqualFold(strings.TrimSpace(c.Fingerprint), fp) {
		return nil, fmt.Errorf("the request's fingerprint %s does not match the fingerprint given %s", fp, c.Fingerprint)
	}

	// the envelope
	ut, err := jwt.ParseGenericUnverified(token)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errNotIDChangeRequest, err)
	}
	if _, typ := idChangeType(ut); typ != idChangeEnvelopeType {
		return nil, errNotIDChangeRequest
	}
	oldID := ac.PrincipalID()
	if oldID == "" {
		return nil, fmt.Errorf("stored account %q has no valid identity key", ac.Subject)
	}
	// VerifyWithKey checks this too; this error says what is wrong
	if ut.Issuer() != oldID {
		return nil, fmt.Errorf("the request is signed by %q, not by the current identity %q of account %q", ut.Issuer(), oldID, ac.Subject)
	}
	// verified only with the key the operator has stored
	claims, err := ut.VerifyWithKey(ac.PrincipalPublicKey())
	if err != nil {
		return nil, fmt.Errorf("the request's signature does not verify with the current identity of account %q: %w", ac.Subject, err)
	}
	env := claims.(*jwt.GenericClaims)
	if env.Subject != ac.Subject {
		return nil, fmt.Errorf("the request is for account %q, not for account %q", env.Subject, ac.Subject)
	}
	if env.Audience != c.OperatorID {
		return nil, fmt.Errorf("the request is for operator %q, not for this operator %q", env.Audience, c.OperatorID)
	}
	if err := c.checkWindow(env.NotBefore, env.Expires); err != nil {
		return nil, err
	}
	if err := onlyFields("the envelope", env.Data, idChangeEnvelopeFields); err != nil {
		return nil, err
	}

	// the request
	inner, ok := env.Data[idChangeRequestJWTField].(string)
	if !ok || inner == "" {
		return nil, errors.New("the envelope does not hold exactly one request")
	}
	rt, err := jwt.ParseGenericUnverified(inner)
	if err != nil {
		return nil, fmt.Errorf("the envelope does not hold a valid request: %w", err)
	}
	rgc, typ := idChangeType(rt)
	if typ != idChangeRequestType {
		return nil, errors.New("the envelope does not hold an account id change request")
	}
	newPub, _ := rgc.Data[idChangePublicKeyField].(string)
	if !isPQAccountKey(newPub) {
		return nil, errors.New("the request's public_key is not a post-quantum account key")
	}
	// VerifyWithKey checks this too; this error says what is wrong
	if err := nkeys.MatchPublicKeyToID(newPub, rgc.Issuer); err != nil {
		return nil, fmt.Errorf("the request's public_key is not the key of its issuer %q: %w", rgc.Issuer, err)
	}
	claims, err = rt.VerifyWithKey(newPub)
	if err != nil {
		return nil, fmt.Errorf("the request's signature does not verify with its public_key: %w", err)
	}
	req := claims.(*jwt.GenericClaims)
	switch {
	case req.Subject != env.Subject:
		return nil, fmt.Errorf("the request is for account %q, but the envelope for %q", req.Subject, env.Subject)
	case req.Audience != env.Audience:
		return nil, fmt.Errorf("the request is for operator %q, but the envelope for %q", req.Audience, env.Audience)
	case req.NotBefore != env.NotBefore || req.Expires != env.Expires:
		return nil, errors.New("the request and the envelope do not share one validity window")
	}
	if err := onlyFields("the request", req.Data, idChangeRequestFields); err != nil {
		return nil, err
	}
	newID := req.Issuer
	skPub, _ := req.Data[idChangeSigningKeyField].(string)
	if !isPQAccountKey(skPub) {
		return nil, errors.New("the request's signing_key is not a post-quantum account key")
	}
	skSig, _ := req.Data[idChangeSigningKeySigField].(string)
	sig, err := base64.RawURLEncoding.Strict().DecodeString(skSig)
	if err != nil || len(sig) == 0 {
		return nil, errors.New("the request's signing_key_sig is not unpadded base64url")
	}
	skKP, err := nkeys.FromPublicKey(skPub)
	if err != nil {
		return nil, err
	}
	if err := skKP.Verify([]byte(newID), sig); err != nil {
		return nil, errors.New("the request's signing_key_sig does not verify with its signing_key")
	}
	skID, err := nkeys.IDFromPublicKey(skPub)
	if err != nil {
		return nil, err
	}

	if err := checkIDChangeNewKeys(ac, newID, skID); err != nil {
		return nil, err
	}

	return &idChangeRequest{
		OldID:        oldID,
		NewPublicKey: newPub,
		NewID:        newID,
		SigningKey:   skPub,
		SigningKeyID: skID,
	}, nil
}

// checkIDChangeNewKeys checks the IDs of a new identity and a new signing key
// against the account ac as it is now. the owner and the operator apply it.
func checkIDChangeNewKeys(ac *jwt.AccountClaims, newID, skID string) error {
	oldID := ac.PrincipalID()
	switch {
	case newID == oldID:
		return errors.New("the new identity is the current identity")
	case ac.SigningKeys.Contains(newID):
		return fmt.Errorf("the new identity %q is already a signing key of account %q", newID, ac.Subject)
	case skID == newID:
		return errors.New("the new signing key is the new identity")
	case skID == oldID:
		return errors.New("the new signing key is the current identity")
	case ac.SigningKeys.Contains(skID):
		return fmt.Errorf("the new signing key %q is already a signing key of account %q", skID, ac.Subject)
	}
	return nil
}

func (c idChangeCheck) checkWindow(nbf, exp int64) error {
	if nbf == 0 || exp == 0 {
		return errors.New("the request has no validity window (nbf and exp)")
	}
	if exp <= nbf {
		return errors.New("the request's validity window is empty")
	}
	if window := time.Duration(exp-nbf) * time.Second; window > c.MaxAge {
		return fmt.Errorf("the request's validity window %s is longer than the maximum age %s", window, c.MaxAge)
	}
	now := c.Now.Unix()
	skew := int64(c.ClockSkew / time.Second)
	if now+skew < nbf {
		return fmt.Errorf("the request is not valid before %s", time.Unix(nbf, 0).UTC().Format(time.RFC3339))
	}
	if now-skew >= exp {
		return fmt.Errorf("the request expired at %s", time.Unix(exp, 0).UTC().Format(time.RFC3339))
	}
	return nil
}
