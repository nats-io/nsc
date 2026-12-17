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
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

// the rotated account is a copy: the claim it came from keeps its keys
func Test_RotateAccountPrincipalCopies(t *testing.T) {
	_, oldPub, oldID := idcKey(t, nkeys.AlgEd25519)
	_, skPub, _ := idcKey(t, nkeys.AlgMLDSA44)
	_, newPub, newID := idcKey(t, nkeys.AlgMLDSA44)
	_, addPub, _ := idcKey(t, nkeys.AlgMLDSA44)
	ac := jwt.NewAccountClaims(oldPub)
	ac.SigningKeys.Add(skPub)

	next, err := rotateAccountPrincipal(ac, newPub, true, addPub)
	require.NoError(t, err)
	require.Equal(t, newID, next.PrincipalID())
	require.Equal(t, ac.Subject, next.Subject)
	require.True(t, next.SigningKeys.Contains(oldID))
	require.True(t, next.SigningKeys.Contains(skPub))
	require.True(t, next.SigningKeys.Contains(addPub))
	require.Len(t, next.SigningKeys, 3)

	require.Equal(t, oldID, ac.PrincipalID())
	require.Len(t, ac.SigningKeys, 1)
	require.True(t, ac.SigningKeys.Contains(skPub))

	next, err = rotateAccountPrincipal(ac, newPub, false)
	require.NoError(t, err)
	require.False(t, next.SigningKeys.Contains(oldID))
	require.Len(t, next.SigningKeys, 1)
}

// an account that doesn't validate after signing is refused
func Test_SignAccountRefusesInvalid(t *testing.T) {
	opKP, err := nkeys.CreatePair(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	_, pub, _ := idcKey(t, nkeys.AlgMLDSA44)
	ac := jwt.NewAccountClaims(pub)
	_, err = signAccount(opKP, ac)
	require.NoError(t, err)

	// an export without a subject: encode takes it, validate doesn't
	ac.Exports.Add(&jwt.Export{Type: jwt.Stream})
	_, err = signAccount(opKP, ac)
	require.ErrorContains(t, err, "the reissued account is not valid")
}

// a public key or key ID names a seed in the keystore
func Test_ResolvePrivateKeyKeystoreFallback(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ks := ts.KeyStore

	kp, err := nkeys.CreatePair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	pub, err := kp.PublicKey()
	require.NoError(t, err)
	id, err := kp.ID()
	require.NoError(t, err)
	seed, err := kp.Seed()
	require.NoError(t, err)

	_, err = resolvePrivateKey(pub, nkeys.PrefixByteAccount, ks)
	require.ErrorContains(t, err, "its seed is not in the keystore")
	_, err = resolvePrivateKey(id, nkeys.PrefixByteAccount, ks)
	require.ErrorContains(t, err, "its seed is not in the keystore")

	_, err = ks.Store(kp)
	require.NoError(t, err)
	for _, v := range []string{pub, id, string(seed)} {
		got, err := resolvePrivateKey(v, nkeys.PrefixByteAccount, ks)
		require.NoError(t, err)
		gotSeed, err := got.Seed()
		require.NoError(t, err)
		require.Equal(t, seed, gotSeed)
	}

	// a public key of another kind is not looked up
	ukp, err := nkeys.CreatePair(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	upub, err := ukp.PublicKey()
	require.NoError(t, err)
	_, err = resolvePrivateKey(upub, nkeys.PrefixByteAccount, ks)
	require.ErrorContains(t, err, "is not a valid account key")
}
