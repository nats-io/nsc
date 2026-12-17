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
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

func idcKey(t *testing.T, alg nkeys.Alg) (nkeys.KeyPair, string, string) {
	t.Helper()
	kp, err := nkeys.CreatePair(nkeys.PrefixByteAccount, alg)
	require.NoError(t, err)
	pub, err := kp.PublicKey()
	require.NoError(t, err)
	id, err := kp.ID()
	require.NoError(t, err)
	return kp, pub, id
}

// idcFixture is an account as the operator has it, and the keys of a request.
type idcFixture struct {
	op      *jwt.OperatorClaims
	ac      *jwt.AccountClaims
	current nkeys.KeyPair
	newKP   nkeys.KeyPair
	newPub  string
	newID   string
	sk      nkeys.KeyPair
	skPub   string
	skID    string
	oldSK   nkeys.KeyPair // an existing signing key of the account
	nbf     int64
	exp     int64
	now     time.Time
}

func newIDCFixture(t *testing.T, kind string) *idcFixture {
	t.Helper()
	_, _, opID := idcKey(t, nkeys.AlgMLDSA44)
	f := &idcFixture{op: &jwt.OperatorClaims{ClaimsData: jwt.ClaimsData{Subject: opID}}}
	switch kind {
	case "classical":
		var pub string
		f.current, pub, _ = idcKey(t, nkeys.AlgEd25519)
		f.ac = jwt.NewAccountClaims(pub)
	case "pq":
		var pub string
		f.current, pub, _ = idcKey(t, nkeys.AlgMLDSA44)
		f.ac = jwt.NewAccountClaims(pub)
	case "rotated":
		// a classical account already rotated to a post-quantum identity
		_, birth, _ := idcKey(t, nkeys.AlgEd25519)
		f.ac = jwt.NewAccountClaims(birth)
		var pub string
		f.current, pub, _ = idcKey(t, nkeys.AlgMLDSA65)
		require.NoError(t, f.ac.SetPrincipal(pub))
		f.ac.SigningKeys.Add(birth)
	default:
		t.Fatalf("unknown kind %q", kind)
	}
	f.ac.Name = "A"
	var oldSKPub string
	f.oldSK, oldSKPub, _ = idcKey(t, nkeys.AlgMLDSA44)
	f.ac.SigningKeys.Add(oldSKPub)
	f.newKP, f.newPub, f.newID = idcKey(t, nkeys.AlgMLDSA44)
	f.sk, f.skPub, f.skID = idcKey(t, nkeys.AlgMLDSA44)
	f.now = time.Now()
	f.nbf = f.now.Unix()
	f.exp = f.nbf + 3600
	return f
}

func (f *idcFixture) check() idChangeCheck {
	return idChangeCheck{
		OperatorID: f.op.Subject,
		Now:        f.now,
		MaxAge:     defaultIDChangeMaxAge,
		ClockSkew:  defaultIDChangeClockSkew,
	}
}

// request returns request claims as the encoder writes them, for a test to change.
func (f *idcFixture) request(t *testing.T) *jwt.GenericClaims {
	t.Helper()
	gc := jwt.NewGenericClaims(f.ac.Subject)
	gc.Audience = f.op.Subject
	gc.NotBefore = f.nbf
	gc.Expires = f.exp
	gc.Data["type"] = idChangeRequestType
	gc.Data[idChangePublicKeyField] = f.newPub
	gc.Data[idChangeSigningKeyField] = f.skPub
	gc.Data[idChangeSigningKeySigField] = signIssuer(t, f.sk, f.newID)
	return gc
}

// signIssuer returns the signing_key_sig of sk over iss.
func signIssuer(t *testing.T, sk nkeys.KeyPair, iss string) string {
	t.Helper()
	sig, err := sk.Sign([]byte(iss))
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(sig)
}

func (f *idcFixture) envelope(request string) *jwt.GenericClaims {
	gc := jwt.NewGenericClaims(f.ac.Subject)
	gc.Audience = f.op.Subject
	gc.NotBefore = f.nbf
	gc.Expires = f.exp
	gc.Data["type"] = idChangeEnvelopeType
	gc.Data[idChangeRequestJWTField] = request
	return gc
}

func encodeGC(t *testing.T, gc *jwt.GenericClaims, kp nkeys.KeyPair) string {
	t.Helper()
	tok, err := gc.Encode(kp)
	require.NoError(t, err)
	return tok
}

// build encodes a request and its envelope. reqMod and envMod change the
// claims before they are signed; nil signers are the fixture's keys.
func (f *idcFixture) build(t *testing.T, reqMod func(*jwt.GenericClaims), reqSigner nkeys.KeyPair, envMod func(*jwt.GenericClaims), envSigner nkeys.KeyPair) string {
	t.Helper()
	rgc := f.request(t)
	if reqMod != nil {
		reqMod(rgc)
	}
	if reqSigner == nil {
		reqSigner = f.newKP
	}
	egc := f.envelope(encodeGC(t, rgc, reqSigner))
	if envMod != nil {
		envMod(egc)
	}
	if envSigner == nil {
		envSigner = f.current
	}
	return encodeGC(t, egc, envSigner)
}

// tamper changes the payload of token and keeps its signature.
func tamper(t *testing.T, token string, mod func(m map[string]any)) string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	mod(m)
	raw, err = json.Marshal(m)
	require.NoError(t, err)
	parts[1] = base64.RawURLEncoding.EncodeToString(raw)
	return strings.Join(parts, ".")
}

func natsOf(m map[string]any) map[string]any {
	return m["nats"].(map[string]any)
}

// tamperRequest changes the request inside token, re-signing nothing.
func tamperRequest(t *testing.T, token string, mod func(m map[string]any)) string {
	t.Helper()
	return tamper(t, token, func(m map[string]any) {
		n := natsOf(m)
		n[idChangeRequestJWTField] = tamper(t, n[idChangeRequestJWTField].(string), mod)
	})
}

func Test_JWTFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("abc.def.ghi"))
	want := hex.EncodeToString(sum[:])
	require.Equal(t, want, jwtFingerprint("abc.def.ghi"))
	require.Equal(t, want, jwtFingerprint("\r\n abc.def.ghi \r\n"))
	require.Equal(t, strings.ToLower(want), want)
}

func Test_IDChangeRequestEncode(t *testing.T) {
	for _, kind := range []string{"classical", "pq", "rotated"} {
		t.Run(kind, func(t *testing.T) {
			f := newIDCFixture(t, kind)
			tok, err := encodeIDChangeRequest(f.ac.Subject, f.op.Subject, f.nbf, f.exp, f.current, f.newKP, f.sk)
			require.NoError(t, err)

			// the format, as the design describes it
			env, err := jwt.ParseGenericUnverified(tok)
			require.NoError(t, err)
			egc := env.UnverifiedClaims().(*jwt.GenericClaims)
			require.Equal(t, f.ac.PrincipalID(), egc.Issuer)
			require.Equal(t, f.ac.Subject, egc.Subject)
			require.Equal(t, f.op.Subject, egc.Audience)
			require.Equal(t, f.nbf, egc.NotBefore)
			require.Equal(t, f.exp, egc.Expires)
			require.Equal(t, idChangeEnvelopeType, egc.Data["type"])
			require.Len(t, egc.Data, 3)
			inner, err := jwt.ParseGenericUnverified(egc.Data[idChangeRequestJWTField].(string))
			require.NoError(t, err)
			rgc := inner.UnverifiedClaims().(*jwt.GenericClaims)
			require.Equal(t, f.newID, rgc.Issuer)
			require.Equal(t, f.ac.Subject, rgc.Subject)
			require.Equal(t, f.op.Subject, rgc.Audience)
			require.Equal(t, f.nbf, rgc.NotBefore)
			require.Equal(t, f.exp, rgc.Expires)
			require.Equal(t, idChangeRequestType, rgc.Data["type"])
			require.Equal(t, f.newPub, rgc.Data[idChangePublicKeyField])
			require.Equal(t, f.skPub, rgc.Data[idChangeSigningKeyField])
			// the signing key signs the utf-8 bytes of iss, raw, with no context
			sig, err := base64.RawURLEncoding.Strict().DecodeString(rgc.Data[idChangeSigningKeySigField].(string))
			require.NoError(t, err)
			require.NoError(t, f.sk.Verify([]byte(f.newID), sig))
			require.LessOrEqual(t, rgc.IssuedAt, egc.IssuedAt)

			req, err := f.check().verify(tok, f.ac)
			require.NoError(t, err)
			require.Equal(t, &idChangeRequest{
				OldID:        f.ac.PrincipalID(),
				NewPublicKey: f.newPub,
				NewID:        f.newID,
				SigningKey:   f.skPub,
				SigningKeyID: f.skID,
			}, req)

			accountID, from, to := peekIDChangeRequest(tok)
			require.Equal(t, f.ac.Subject, accountID)
			require.Equal(t, f.ac.PrincipalID(), from)
			require.Equal(t, f.newID, to)

			// peek reads only requests
			accountID, _, _ = peekIDChangeRequest(mustEncodeAccount(t, f))
			require.Empty(t, accountID)
			accountID, _, _ = peekIDChangeRequest("junk")
			require.Empty(t, accountID)
		})
	}
}

func Test_IDChangeRequestVerify(t *testing.T) {
	for _, kind := range []string{"classical", "pq", "rotated"} {
		t.Run(kind, func(t *testing.T) {
			f := newIDCFixture(t, kind)
			good := f.build(t, nil, nil, nil, nil)
			otherKP, otherPub, _ := idcKey(t, nkeys.AlgMLDSA44)
			edKP, edPub, _ := idcKey(t, nkeys.AlgEd25519)
			_, _, otherOpID := idcKey(t, nkeys.AlgMLDSA44)
			oldSKPub, _ := f.oldSK.PublicKey()
			currentPub := f.ac.PrincipalPublicKey()

			type tc struct {
				name    string
				token   func() string
				check   func(c *idChangeCheck)
				account func() *jwt.AccountClaims // the stored account, f.ac when nil
				err     string
			}
			cases := []tc{
				{name: "ok", token: func() string { return good }},
				{name: "white space", token: func() string { return "\n  " + good + "\r\n" }},
				{name: "fingerprint matches", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Fingerprint = jwtFingerprint(good) }},
				{name: "fingerprint matches upper case", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Fingerprint = strings.ToUpper(jwtFingerprint(good)) }},
				{name: "fingerprint mismatch", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Fingerprint = jwtFingerprint(good + "x") }, err: "does not match the fingerprint"},
				{name: "not a jwt", token: func() string { return "junk" }, err: "not an account id change request"},
				{name: "an account jwt", token: func() string { return mustEncodeAccount(t, f) },
					err: "not an account id change request"},

				// the envelope
				{name: "envelope type", token: func() string {
					return f.build(t, nil, nil, func(gc *jwt.GenericClaims) { gc.Data["type"] = idChangeRequestType }, nil)
				}, err: "not an account id change request"},
				{name: "envelope type tampered", token: func() string {
					return tamper(t, good, func(m map[string]any) { natsOf(m)["type"] = "x" })
				}, err: "not an account id change request"},
				{name: "another account", token: func() string {
					return f.build(t, nil, nil, func(gc *jwt.GenericClaims) { gc.Subject = edPub }, nil)
				}, err: "not for account"},
				{name: "envelope sub tampered", token: func() string {
					return tamper(t, good, func(m map[string]any) { m["sub"] = edPub })
				}, err: "does not verify with the current identity"},
				{name: "envelope signed by the new identity", token: func() string {
					return f.build(t, nil, nil, nil, f.newKP)
				}, err: "not by the current identity"},
				{name: "envelope signed by a signing key", token: func() string {
					return f.build(t, nil, nil, nil, f.oldSK)
				}, err: "not by the current identity"},
				{name: "envelope signed by another key", token: func() string {
					return f.build(t, nil, nil, nil, otherKP)
				}, err: "not by the current identity"},
				{name: "envelope iss tampered", token: func() string {
					// a key of the same algorithm, so that the header matches
					sameAlg, _, _ := idcKey(t, f.current.Algorithm())
					return tamper(t, f.build(t, nil, nil, nil, sameAlg), func(m map[string]any) { m["iss"] = f.ac.PrincipalID() })
				}, err: "does not verify with the current identity"},
				{name: "envelope signature", token: func() string {
					sig := good[strings.LastIndex(good, ".")+1:]
					flip := "A"
					if strings.HasPrefix(sig, "A") {
						flip = "B"
					}
					return good[:len(good)-len(sig)] + flip + sig[1:]
				}, err: "does not verify with the current identity"},
				{name: "stale account", token: func() string { return good },
					account: func() *jwt.AccountClaims {
						_, p, _ := idcKey(t, nkeys.AlgMLDSA44)
						rotated, err := rotateAccountPrincipal(f.ac, p, true)
						require.NoError(t, err)
						return rotated
					}, err: "not by the current identity"},
				{name: "wrong operator", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Audience = otherOpID }, nil, func(gc *jwt.GenericClaims) { gc.Audience = otherOpID }, nil)
				}, err: "not for this operator"},
				{name: "envelope aud tampered", token: func() string {
					return tamper(t, good, func(m map[string]any) { m["aud"] = otherOpID })
				}, err: "does not verify"},
				{name: "envelope extra field", token: func() string {
					return f.build(t, nil, nil, func(gc *jwt.GenericClaims) { gc.Data["account"] = "x" }, nil)
				}, err: `unexpected field "account"`},

				// the window
				{name: "no nbf", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.NotBefore = 0 }, nil, func(gc *jwt.GenericClaims) { gc.NotBefore = 0 }, nil)
				}, err: "no validity window"},
				{name: "no exp", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Expires = 0 }, nil, func(gc *jwt.GenericClaims) { gc.Expires = 0 }, nil)
				}, err: "no validity window"},
				{name: "empty window", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Expires = f.nbf }, nil, func(gc *jwt.GenericClaims) { gc.Expires = f.nbf }, nil)
				}, err: "window is empty"},
				{name: "window too long", token: func() string {
					e := f.nbf + int64(defaultIDChangeMaxAge/time.Second) + 1
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Expires = e }, nil, func(gc *jwt.GenericClaims) { gc.Expires = e }, nil)
				}, err: "longer than the maximum age"},
				{name: "window at maximum age", token: func() string {
					e := f.nbf + int64(defaultIDChangeMaxAge/time.Second)
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Expires = e }, nil, func(gc *jwt.GenericClaims) { gc.Expires = e }, nil)
				}},
				{name: "operator max age", token: func() string { return good },
					check: func(c *idChangeCheck) { c.MaxAge = 30 * time.Minute }, err: "longer than the maximum age"},
				{name: "expired", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Now = time.Unix(f.exp, 0).Add(defaultIDChangeClockSkew) }, err: "expired"},
				{name: "expired within skew", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Now = time.Unix(f.exp, 0).Add(defaultIDChangeClockSkew - time.Second) }},
				{name: "expired without skew", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Now = time.Unix(f.exp, 0); c.ClockSkew = 0 }, err: "expired"},
				{name: "not yet valid", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Now = time.Unix(f.nbf, 0).Add(-defaultIDChangeClockSkew - time.Second) }, err: "not valid before"},
				{name: "not yet valid within skew", token: func() string { return good },
					check: func(c *idChangeCheck) { c.Now = time.Unix(f.nbf, 0).Add(-defaultIDChangeClockSkew) }},
				{name: "envelope exp tampered", token: func() string {
					return tamper(t, good, func(m map[string]any) { m["exp"] = f.exp + 60 })
				}, err: "does not verify"},

				// the request
				{name: "no request", token: func() string {
					return f.build(t, nil, nil, func(gc *jwt.GenericClaims) { delete(gc.Data, idChangeRequestJWTField) }, nil)
				}, err: "exactly one request"},
				{name: "two requests", token: func() string {
					return f.build(t, nil, nil, func(gc *jwt.GenericClaims) {
						r := gc.Data[idChangeRequestJWTField]
						gc.Data[idChangeRequestJWTField] = []any{r, r}
					}, nil)
				}, err: "exactly one request"},
				{name: "request is not a jwt", token: func() string {
					return f.build(t, nil, nil, func(gc *jwt.GenericClaims) { gc.Data[idChangeRequestJWTField] = "junk" }, nil)
				}, err: "does not hold a valid request"},
				{name: "request swapped", token: func() string {
					// another valid request, for the same account and window, from other keys
					g := *f
					g.newKP, g.newPub, g.newID = idcKey(t, nkeys.AlgMLDSA44)
					other := g.build(t, nil, nil, nil, nil)
					return tamper(t, good, func(m map[string]any) {
						natsOf(m)[idChangeRequestJWTField] = innerOf(t, other)
					})
				}, err: "does not verify with the current identity"},
				{name: "request type", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Data["type"] = idChangeEnvelopeType }, nil, nil, nil)
				}, err: "does not hold an account id change request"},
				{name: "request sub", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Subject = edPub }, nil, nil, nil)
				}, err: "the request is for account"},
				{name: "request aud", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Audience = otherOpID }, nil, nil, nil)
				}, err: "the request is for operator"},
				{name: "request nbf", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.NotBefore = f.nbf - 1 }, nil, nil, nil)
				}, err: "do not share one validity window"},
				{name: "request exp", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Expires = f.exp + 1 }, nil, nil, nil)
				}, err: "do not share one validity window"},
				{name: "request without window", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.NotBefore, gc.Expires = 0, 0 }, nil, nil, nil)
				}, err: "do not share one validity window"},
				{name: "request extra field", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Data["limits"] = map[string]any{"conn": -1} }, nil, nil, nil)
				}, err: `unexpected field "limits"`},
				{name: "public_key missing", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { delete(gc.Data, idChangePublicKeyField) }, nil, nil, nil)
				}, err: "public_key is not a post-quantum account key"},
				{name: "public_key classical", token: func() string {
					g := *f
					g.newKP, g.newPub, g.newID = edKP, edPub, edPub
					return g.build(t, nil, nil, nil, nil)
				}, err: "public_key is not a post-quantum account key"},
				{name: "public_key not the issuer's", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Data[idChangePublicKeyField] = otherPub }, nil, nil, nil)
				}, err: "is not the key of its issuer"},
				{name: "request signed by another key", token: func() string {
					return f.build(t, nil, otherKP, nil, nil)
				}, err: "is not the key of its issuer"},
				{name: "request signature", token: func() string {
					// the request is changed, and the envelope re-signed over it
					rtok := encodeGC(t, f.request(t), f.newKP)
					rtok = tamper(t, rtok, func(m map[string]any) { m["name"] = "x" })
					return encodeGC(t, f.envelope(rtok), f.current)
				}, err: "does not verify with its public_key"},
				{name: "request tampered inside the envelope", token: func() string {
					return tamperRequest(t, good, func(m map[string]any) { natsOf(m)[idChangeSigningKeyField] = otherPub })
				}, err: "does not verify with the current identity"},
				{name: "signing_key missing", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { delete(gc.Data, idChangeSigningKeyField) }, nil, nil, nil)
				}, err: "signing_key is not a post-quantum account key"},
				{name: "signing_key classical", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) {
						gc.Data[idChangeSigningKeyField] = edPub
						gc.Data[idChangeSigningKeySigField] = signIssuer(t, edKP, f.newID)
					}, nil, nil, nil)
				}, err: "signing_key is not a post-quantum account key"},
				{name: "signing_key not an account key", token: func() string {
					_, up, _ := idcKeyPrefix(t, nkeys.PrefixByteUser)
					return f.build(t, func(gc *jwt.GenericClaims) { gc.Data[idChangeSigningKeyField] = up }, nil, nil, nil)
				}, err: "signing_key is not a post-quantum account key"},
				{name: "signing_key_sig missing", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) { delete(gc.Data, idChangeSigningKeySigField) }, nil, nil, nil)
				}, err: "signing_key_sig is not unpadded base64url"},
				{name: "signing_key_sig padded", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) {
						s, err := f.sk.Sign([]byte(f.newID))
						require.NoError(t, err)
						gc.Data[idChangeSigningKeySigField] = base64.URLEncoding.EncodeToString(s) + "=="
					}, nil, nil, nil)
				}, err: "signing_key_sig is not unpadded base64url"},
				{name: "signing_key_sig by another key", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) {
						gc.Data[idChangeSigningKeySigField] = signIssuer(t, otherKP, f.newID)
					}, nil, nil, nil)
				}, err: "signing_key_sig does not verify"},
				{name: "signing_key_sig over other bytes", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) {
						gc.Data[idChangeSigningKeySigField] = signIssuer(t, f.sk, f.newPub)
					}, nil, nil, nil)
				}, err: "signing_key_sig does not verify"},
				{name: "signing_key_sig with a context", token: func() string {
					return f.build(t, func(gc *jwt.GenericClaims) {
						s, err := f.sk.SignWithContext([]byte(f.newID), "nats")
						require.NoError(t, err)
						gc.Data[idChangeSigningKeySigField] = base64.RawURLEncoding.EncodeToString(s)
					}, nil, nil, nil)
				}, err: "signing_key_sig does not verify"},

				// the new keys
				{name: "new identity is an existing signing key", token: func() string {
					g := *f
					g.newKP = f.oldSK
					g.newPub = oldSKPub
					g.newID, _ = f.oldSK.ID()
					return g.build(t, nil, nil, nil, nil)
				}, err: "is already a signing key"},
				{name: "signing key is the new identity", token: func() string {
					g := *f
					g.sk, g.skPub = f.newKP, f.newPub
					return g.build(t, nil, nil, nil, nil)
				}, err: "the new signing key is the new identity"},
				{name: "signing key is an existing signing key", token: func() string {
					g := *f
					g.sk, g.skPub = f.oldSK, oldSKPub
					return g.build(t, nil, nil, nil, nil)
				}, err: "is already a signing key"},
			}
			if nkeys.Algorithm(currentPub).IsPostQuantum() {
				cases = append(cases,
					tc{name: "new identity is the current identity", token: func() string {
						g := *f
						g.newKP, g.newPub, g.newID = f.current, currentPub, f.ac.PrincipalID()
						return g.build(t, nil, nil, nil, nil)
					}, err: "the new identity is the current identity"},
					tc{name: "signing key is the current identity", token: func() string {
						g := *f
						g.sk, g.skPub = f.current, currentPub
						return g.build(t, nil, nil, nil, nil)
					}, err: "the new signing key is the current identity"},
				)
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					chk := f.check()
					if c.check != nil {
						c.check(&chk)
					}
					ac := f.ac
					if c.account != nil {
						ac = c.account()
					}
					req, err := chk.verify(c.token(), ac)
					if c.err == "" {
						require.NoError(t, err)
						require.Equal(t, f.newID, req.NewID)
						return
					}
					require.ErrorContains(t, err, c.err)
					require.Nil(t, req)
				})
			}
		})
	}
}

func idcKeyPrefix(t *testing.T, prefix nkeys.PrefixByte) (nkeys.KeyPair, string, string) {
	t.Helper()
	kp, err := nkeys.CreatePair(prefix, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	pub, _ := kp.PublicKey()
	id, _ := kp.ID()
	return kp, pub, id
}

func innerOf(t *testing.T, token string) string {
	t.Helper()
	ut, err := jwt.ParseGenericUnverified(token)
	require.NoError(t, err)
	return ut.UnverifiedClaims().(*jwt.GenericClaims).Data[idChangeRequestJWTField].(string)
}

func mustEncodeAccount(t *testing.T, f *idcFixture) string {
	t.Helper()
	okp, err := nkeys.CreatePair(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	tok, err := f.ac.Encode(okp)
	require.NoError(t, err)
	return tok
}

func Test_IDChangeRequestApply(t *testing.T) {
	for _, strict := range []bool{false, true} {
		f := newIDCFixture(t, "classical")
		scoped := jwt.NewUserScope()
		_, scopedPub, _ := idcKey(t, nkeys.AlgMLDSA44)
		scoped.Key = scopedPub
		scoped.Role = "admin"
		f.ac.SigningKeys.AddScopedSigner(scoped)
		f.ac.Limits.Conn = 7
		before := len(f.ac.SigningKeys)
		req, err := f.check().verify(f.build(t, nil, nil, nil, nil), f.ac)
		require.NoError(t, err)
		// as process-id-change-request applies it
		next, err := rotateAccountPrincipal(f.ac, req.NewPublicKey, !strict, req.SigningKey)
		require.NoError(t, err)

		require.Equal(t, f.ac.Subject, next.Subject)
		require.Equal(t, f.newPub, next.PrincipalPublicKey())
		require.Equal(t, f.newID, next.PrincipalID())
		s, ok := next.SigningKeys.GetScope(f.skPub)
		require.True(t, ok)
		require.Nil(t, s)
		s, ok = next.SigningKeys.GetScope(scopedPub)
		require.True(t, ok)
		require.NotNil(t, s)
		require.Equal(t, int64(7), next.Limits.Conn)
		if strict {
			require.False(t, next.SigningKeys.Contains(req.OldID))
			require.Len(t, next.SigningKeys, before+1)
		} else {
			s, ok = next.SigningKeys.GetScope(req.OldID)
			require.True(t, ok)
			require.Nil(t, s)
			require.Len(t, next.SigningKeys, before+2)
		}
		// the stored copy is not changed
		require.Len(t, f.ac.SigningKeys, before)
		require.Equal(t, f.ac.Subject, f.ac.PrincipalID())
	}
}
