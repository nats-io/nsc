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
	"slices"
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
)

// newKey returns the key in after that isn't in before.
func newKey(t *testing.T, before, after []string) string {
	t.Helper()
	for _, k := range after {
		if !slices.Contains(before, k) {
			return k
		}
	}
	t.Fatal("no signing key was added")
	return ""
}

// addSigningKey generates a signing key for account and returns its public key.
func addSigningKey(t *testing.T, ts *TestStore, account string) string {
	t.Helper()
	before, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", account, "--sk", "generate")
	require.NoError(t, err)
	after, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	return newKey(t, before.SigningKeys.Keys(), after.SigningKeys.Keys())
}

// addOperatorSigningKey generates an operator signing key and returns its public key.
func addOperatorSigningKey(t *testing.T, ts *TestStore) string {
	t.Helper()
	before, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
	require.NoError(t, err)
	after, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	return newKey(t, before.SigningKeys, after.SigningKeys)
}

// forgetKey removes a seed from the keystore, as on a machine that never had it.
func forgetKey(t *testing.T, ts *TestStore, id string) {
	t.Helper()
	require.NoError(t, ts.KeyStore.Remove(id))
}

// newPQStore makes operator O with ML-DSA keys and account A.
func newPQStore(t *testing.T) *TestStore {
	t.Helper()
	ts := NewEmptyStore(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	ts.AddAccount(t, "A")
	return ts
}

func Test_StoreLoadsUserSignedByRemovedSigningKey(t *testing.T) {
	ts := newPQStore(t)
	defer ts.Done(t)
	sk1 := addSigningKey(t, ts, "A")
	sk2 := addSigningKey(t, ts, "A")
	_, err := ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "u", "-K", sk1)
	require.NoError(t, err)
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "gone", "-K", sk1)
	require.NoError(t, err)

	// rotate sk1 out, and lose its seed
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-sk", sk1)
	require.NoError(t, err)
	forgetKey(t, ts, sk1)

	// the users still load
	uc, err := ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk1), uc.Issuer)
	_, err = ExecuteCmd(createDescribeUserCmd(), "--account", "A", "--name", "u")
	require.NoError(t, err)

	// but they are not valid
	out, err := ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.Error(t, err)
	require.Contains(t, out.Out, `user "u" JWT signature could not be verified`)
	require.Contains(t, out.Out, `user "u" is not issued by account or account signing keys`)

	// one is signed again with the remaining key, the other deleted
	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "u", "-K", sk2, "--tag", "resigned")
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk2), uc.Issuer)
	_, err = ExecuteCmd(createDeleteUserCmd(), "--account", "A", "--name", "gone")
	require.NoError(t, err)

	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)
}

func Test_StoreLoadsUserAfterForcedAccountReissue(t *testing.T) {
	ts := newPQStore(t)
	defer ts.Done(t)
	sk := addSigningKey(t, ts, "A")
	// signed by the account identity
	_, err := ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	// the identity seed is lost: rotate it without proof
	forgetKey(t, ts, ac.PrincipalID())
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44", "--force")
	require.NoError(t, err)

	uc, err := ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	require.Equal(t, ac.Subject, uc.Issuer)
	_, err = ExecuteCmd(createDescribeUserCmd(), "--account", "A", "--name", "u")
	require.NoError(t, err)
	out, err := ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.Error(t, err)
	require.Contains(t, out.Out, `user "u" JWT signature could not be verified`)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "u", "-K", sk, "--tag", "resigned")
	require.NoError(t, err)
	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)
}

func Test_StoreLoadsAccountsAfterOperatorSigningKeyRotated(t *testing.T) {
	ts := newPQStore(t)
	defer ts.Done(t)
	sk := addOperatorSigningKey(t, ts)
	_, err := ExecuteCmd(HoistRootFlags(CreateAddAccountCmd()), "--name", "S", "-K", sk)
	require.NoError(t, err)

	// rotate sk, and its seed is not in the keyring
	_, err = ExecuteCmd(createEditOperatorCmd(), "--rm-sk", sk)
	require.NoError(t, err)
	forgetKey(t, ts, sk)

	// every account still loads, including the ones sk never signed
	for _, n := range []string{"A", "S"} {
		_, err = ts.Store.ReadAccountClaim(n)
		require.NoError(t, err)
		_, err = ExecuteCmd(createDescribeAccountCmd(), "--name", n)
		require.NoError(t, err)
	}
	_, err = ExecuteCmd(createListAccountsCmd())
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u")
	require.NoError(t, err)

	// but the account signed by sk is not valid
	out, err := ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.Error(t, err)
	require.Contains(t, out.Out, "Account is not issued by operator or operator signing keys")

	// until it is signed again by the operator
	_, err = ExecuteCmd(createEditAccount(), "--name", "S", "--tag", "resigned")
	require.NoError(t, err)
	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)
}

func Test_ValidateReportsRotatedSigningKeyWithSeedInKeyring(t *testing.T) {
	ts := newPQStore(t)
	defer ts.Done(t)
	sk := addSigningKey(t, ts, "A")
	_, err := ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "u", "-K", sk)
	require.NoError(t, err)

	// rotate sk, but its seed stays in the keyring
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-sk", sk)
	require.NoError(t, err)

	// the seed doesn't make the user valid
	_, err = ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	out, err := ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.Error(t, err)
	require.Contains(t, out.Out, `user "u" is not issued by account or account signing keys`)

	// and the rotated key can no longer sign
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "v", "-K", sk)
	require.Error(t, err)
}

func Test_StoreLoadsWithSigningKeysMissing(t *testing.T) {
	ts := newPQStore(t)
	defer ts.Done(t)
	sk := addSigningKey(t, ts, "A")
	_, err := ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "u", "-K", sk)
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "v")
	require.NoError(t, err)
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	// every signer is missing: still configured, but no seed in the keyring
	forgetKey(t, ts, oc.Subject)
	forgetKey(t, ts, ac.PrincipalID())
	forgetKey(t, ts, sk)

	// everything loads and is valid
	_, err = ExecuteCmd(createDescribeOperatorCmd())
	require.NoError(t, err)
	_, err = ExecuteCmd(createDescribeAccountCmd(), "--name", "A")
	require.NoError(t, err)
	for _, n := range []string{"u", "v"} {
		_, err = ExecuteCmd(createDescribeUserCmd(), "--account", "A", "--name", n)
		require.NoError(t, err)
	}
	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)

	// but nothing can be signed
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "w")
	require.Error(t, err)
	_, err = ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "u", "--tag", "x")
	require.Error(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--tag", "x")
	require.Error(t, err)
}

func Test_ValidateReportsUserInWrongAccount(t *testing.T) {
	ts := newPQStore(t)
	defer ts.Done(t)
	_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "B")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "B", "--name", "u")
	require.NoError(t, err)

	// a user of B written into the directory of A
	raw, err := ts.Store.ReadRawUserClaim("B", "u")
	require.NoError(t, err)
	require.NoError(t, ts.Store.Write(raw, store.Accounts, "A", store.Users, store.JwtName("u")))

	_, err = ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	out, err := ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.Error(t, err)
	require.Contains(t, out.Out, `is issued by account`)
}

func Test_PullRefusesUnknownOperatorSigner(t *testing.T) {
	// the same refusal for a post-quantum account, which can't be verified
	// without its issuer key, and an ed25519 one, which verifies on its own
	for _, alg := range []nkeys.Alg{nkeys.AlgMLDSA44, nkeys.AlgEd25519} {
		t.Run(alg.String(), func(t *testing.T) {
			okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			as, m := RunTestAccountServerWithOperatorKP(t, okp, TasOpts{Vers: 2})
			defer as.Close()

			ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
			defer ts.Done(t)
			ts.AddAccount(t, "A")
			aid, err := ts.GetAccountKey(t, "A").ID()
			require.NoError(t, err)

			// the operator signs with a key that the local operator JWT doesn't have yet
			sk, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			ac, ok := store.UnverifiedClaims[*jwt.AccountClaims](string(m[aid]))
			require.True(t, ok)
			ac.Tags.Add("new-signer")
			tok, err := ac.Encode(sk)
			require.NoError(t, err)
			m[aid] = []byte(tok)

			out, err := ExecuteCmd(createPullCmd(), "--overwrite-newer")
			require.Error(t, err)
			msg := out.Out + out.Err
			require.Contains(t, msg, "the operator's signing keys have changed")
			require.Contains(t, msg, "make a backup of your environment")
			require.Contains(t, msg, "nsc pull --all")
			require.NotContains(t, msg, "from the operator's owner")
			local, err := ts.Store.ReadAccountClaim("A")
			require.NoError(t, err)
			require.False(t, local.Tags.Contains("new-signer"))

			// pull --all fetched the operator and it still lacks the key, so
			// the operator JWT has to come from its owner
			out, err = ExecuteCmd(createPullCmd(), "--all", "--overwrite-newer")
			require.Error(t, err)
			require.Contains(t, out.Out+out.Err, "from the operator's owner")
			local, err = ts.Store.ReadAccountClaim("A")
			require.NoError(t, err)
			require.False(t, local.Tags.Contains("new-signer"))

			// a signature that doesn't verify is refused: signed by the
			// operator, with the signature of another token
			ac.Tags.Add("tampered")
			good, err := ac.Encode(okp)
			require.NoError(t, err)
			m[aid] = []byte(good[:strings.LastIndex(good, ".")+1] + tok[strings.LastIndex(tok, ".")+1:])
			_, err = ExecuteCmd(createPullCmd(), "--overwrite-newer")
			require.Error(t, err)
			local, err = ts.Store.ReadAccountClaim("A")
			require.NoError(t, err)
			require.False(t, local.Tags.Contains("tampered"))
		})
	}
}

func Test_PullUnknownSignerResolverHint(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	op, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	op.AccountServerURL = "nats://localhost:4222"
	sk, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	require.NoError(t, err)
	skPub, err := sk.PublicKey()
	require.NoError(t, err)

	var p PullParams
	r := store.NewReport(store.OK, "pull")
	p.refuseUnknownSigner(r, ts.Store, op, "A", skPub)
	require.False(t, r.OK())
	require.Contains(t, r.Message(), "from the operator's owner, copy it to")
	require.Contains(t, r.Message(), store.JwtName("O"))

	// an issuer that isn't an operator key isn't a changed signing key
	akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	require.NoError(t, err)
	aPub, err := akp.PublicKey()
	require.NoError(t, err)
	r = store.NewReport(store.OK, "pull")
	p.refuseUnknownSigner(r, ts.Store, op, "A", aPub)
	require.Contains(t, r.Message(), "is not signed by local operator")
}

func Test_PullDoesNotStoreForgedOperator(t *testing.T) {
	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	as, m := RunTestAccountServerWithOperatorKP(t, okp, TasOpts{Vers: 2})
	defer as.Close()

	ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
	defer ts.Done(t)

	// the server returns the operator JWT signed by a key that isn't one of
	// the operator's keys
	oc, ok := store.UnverifiedClaims[*jwt.OperatorClaims](string(m["operator"]))
	require.True(t, ok)
	oc.Tags.Add("forged")
	other, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	opk, err := okp.PublicKey()
	require.NoError(t, err)
	// the claims of the operator, signed by the other key
	forged := jwt.NewOperatorClaims(opk)
	forged.Name = oc.Name
	forged.Tags = oc.Tags
	forged.SigningKeys = oc.SigningKeys
	tok, err := forged.EncodeWithSigner(other, func(pub string, data []byte) ([]byte, error) {
		return other.Sign(data)
	})
	require.NoError(t, err)
	m["operator"] = []byte(tok)

	out, err := ExecuteCmd(createPullCmd(), "--all", "--overwrite-newer")
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err, "is not a key of the operator")
	local, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.False(t, local.Tags.Contains("forged"))
}
