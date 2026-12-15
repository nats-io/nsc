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
	"os"
	"path/filepath"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
)

// sameUserClaimsExceptKey requires a and b to be equal except for the user key,
// iat, jti, issuer and issuer account
func sameUserClaimsExceptKey(t *testing.T, a, b *jwt.UserClaims) {
	t.Helper()
	x, y := *a, *b
	x.Subject, y.Subject = "", ""
	x.PublicKey, y.PublicKey = "", ""
	sameUserClaims(t, &x, &y)
}

// requireUserCreds requires the creds file of the user to hold its stored jwt
// and the seed of key
func requireUserCreds(t *testing.T, ts *TestStore, account, user string, key string) {
	t.Helper()
	creds, err := os.ReadFile(ts.KeyStore.CalcUserCredsPath(account, user))
	require.NoError(t, err)
	require.Contains(t, string(creds), readUserToken(t, ts, account, user))
	seed, err := ts.KeyStore.GetSeed(key)
	require.NoError(t, err)
	require.Contains(t, string(creds), seed)
}

func Test_ReissueUserHelp(t *testing.T) {
	out, err := ExecuteCmd(createReIssueUserCmd(), "--help")
	require.NoError(t, err)
	for _, s := range []string{"--alg", "--new-key", "--account", "--name", "nsc reissue user"} {
		require.Contains(t, out.Out, s)
	}
}

func Test_ReissueUser(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	_, err := ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "U", "--allow-pub", "foo", "--tag", "t1")
	require.NoError(t, err)

	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	oldToken := readUserToken(t, ts, "A", "U")
	oldSeed, err := ts.KeyStore.GetSeed(before.Subject)
	require.NoError(t, err)

	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "reissued user \"U\"")
	require.Contains(t, out.Out+out.Err, ts.KeyStore.CalcUserCredsPath("A", "U")[len(ts.Dir):])

	after, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotEqual(t, before.Subject, after.Subject)
	require.Equal(t, "U", after.Name)
	require.Equal(t, before.Issuer, after.Issuer)
	require.Equal(t, before.IssuerAccount, after.IssuerAccount)
	require.Equal(t, jwt.TagList{"t1"}, after.Tags)
	require.True(t, after.Pub.Allow.Contains("foo"))
	sameUserClaimsExceptKey(t, before, after)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(after.Subject))

	// the stored jwt verifies against the account
	_, err = ts.Store.DecodeClaim(readUserToken(t, ts, "A", "U"), "A")
	require.NoError(t, err)

	// the new seed is stored, the old one is gone
	require.True(t, ts.KeyStore.HasPrivateKey(after.Subject))
	require.False(t, ts.KeyStore.HasPrivateKey(before.Subject))

	// the creds file has the new jwt and seed
	requireUserCreds(t, ts, "A", "U", after.Subject)
	creds, err := os.ReadFile(ts.KeyStore.CalcUserCredsPath("A", "U"))
	require.NoError(t, err)
	require.NotContains(t, string(creds), oldToken)
	require.NotContains(t, string(creds), oldSeed)
}

func Test_ReissueUserKeepsSharedOldKey(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	old := ts.GetUserPublicKey(t, "A", "U")
	// a second user with the same key
	_, err := ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "V", "--public-key", old)
	require.NoError(t, err)

	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "still used by O/A/V")
	require.True(t, ts.KeyStore.HasPrivateKey(old))
}

func Test_ReissueUserKeepsOldKeyUsedByOtherOperator(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	old := ts.GetUserPublicKey(t, "A", "U")

	// another operator sharing the keystore has a user with the same key
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O2")
	require.NoError(t, err)
	useTestStore(t, ts, "O2")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "B")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "B", "--name", "W", "--public-key", old)
	require.NoError(t, err)

	useTestStore(t, ts, "O")
	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "still used by O2/B/W")
	require.True(t, ts.KeyStore.HasPrivateKey(old))
}

func Test_ReissueUserToSigningKey(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	sk := addAccountSK(t, ts, "A")
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)

	_, err = ExecuteCmd(HoistRootFlags(createReIssueUserCmd()), "--account", "A", "--name", "U", "-K", sk)
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotEqual(t, before.Subject, uc.Subject)
	require.Equal(t, store.CanonicalKeyID(sk), uc.Issuer)
	require.Equal(t, ac.Subject, uc.IssuerAccount)
	sameUserClaimsExceptKey(t, before, uc)
	_, err = ts.Store.DecodeClaim(readUserToken(t, ts, "A", "U"), "A")
	require.NoError(t, err)

	// a key that isn't the account's is refused
	seed, _, _ := CreateAccountKey(t)
	_, err = ExecuteCmd(HoistRootFlags(createReIssueUserCmd()), "--account", "A", "--name", "U", "-K", string(seed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not an authorized signer")
}

func Test_ReissueUserWithoutIssuerSeed(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	sk := addAccountSK(t, ts, "A")
	apk := ts.GetAccountPublicKey(t, "A")
	require.NoError(t, ts.KeyStore.Remove(apk))
	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)

	// the account signing key is available, but without -K it isn't used
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.Error(t, err)
	require.Contains(t, err.Error(), apk)
	require.Contains(t, err.Error(), "-K")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, before.Subject, uc.Subject)
	require.True(t, ts.KeyStore.HasPrivateKey(before.Subject))

	_, err = ExecuteCmd(HoistRootFlags(createReIssueUserCmd()), "--account", "A", "--name", "U", "-K", sk)
	require.NoError(t, err)
}

func Test_ReissueUserScopeRules(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	scoped := addAccountSK(t, ts, "A")
	_, err := ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", scoped, "--subs", "5", "--role", "r")
	require.NoError(t, err)
	unscoped := addAccountSK(t, ts, "A")
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "S", "-K", "r")
	require.NoError(t, err)
	ts.AddUser(t, "A", "N")

	// a scoped user keeps its scope
	before, err := ts.Store.ReadUserClaim("A", "S")
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "S")
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "S")
	require.NoError(t, err)
	require.NotEqual(t, before.Subject, uc.Subject)
	require.Equal(t, store.CanonicalKeyID(scoped), uc.Issuer)
	require.True(t, uc.HasEmptyPermissions())

	// scoped -> a non-scoped signing key is allowed, with a warning
	out, err := ExecuteCmd(HoistRootFlags(createReIssueUserCmd()), "--account", "A", "--name", "S", "-K", unscoped)
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "full access to the account")
	moved, err := ts.Store.ReadUserClaim("A", "S")
	require.NoError(t, err)
	require.NotEqual(t, uc.Subject, moved.Subject)
	require.Equal(t, store.CanonicalKeyID(unscoped), moved.Issuer)

	keys, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)

	// unscoped user with permissions -> scoped key is refused
	_, err = ExecuteCmd(HoistRootFlags(createReIssueUserCmd()), "--account", "A", "--name", "N", "-K", scoped)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scoped users require no permissions or limits set")
	n, err := ts.Store.ReadUserClaim("A", "N")
	require.NoError(t, err)
	require.Equal(t, ac.Subject, n.Issuer)

	after, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)
	require.ElementsMatch(t, keys, after)
}

func Test_ReissueUserRevoked(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	old := ts.GetUserPublicKey(t, "A", "U")
	_, err := ExecuteCmd(createRevokeUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	at := ac.Revocations[old]
	require.NotZero(t, at)

	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotEqual(t, old, uc.Subject)

	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, at, ac.Revocations[old])
	require.Zero(t, ac.Revocations[uc.Subject])
}

func Test_ReissueUserNewKey(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")

	old := ts.GetUserPublicKey(t, "A", "U")
	credsPath := ts.KeyStore.CalcUserCredsPath("A", "U")
	_, err := os.Stat(credsPath)
	require.NoError(t, err)

	seed, pub, _ := CreateUserKey(t)
	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", string(seed))
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "creds were not written")
	require.Contains(t, out.Out+out.Err, "removed the stale creds file")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, pub, uc.Subject)
	_, err = ts.Store.DecodeClaim(readUserToken(t, ts, "A", "U"), "A")
	require.NoError(t, err)
	// a key given on a flag is user-managed: never stored, so no creds either
	require.False(t, ts.KeyStore.HasPrivateKey(pub))
	_, err = os.Stat(credsPath)
	require.True(t, os.IsNotExist(err))
	// the generated outgoing key is removed
	require.False(t, ts.KeyStore.HasPrivateKey(old))

	// a path to a seed works too
	seed2, pub2, _ := CreateUserKey(t)
	fp := ts.AddSubDir(t, "keys")
	fp = fp + "/u.nk"
	require.NoError(t, os.WriteFile(fp, seed2, 0o600))
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", fp)
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, pub2, uc.Subject)
	require.False(t, ts.KeyStore.HasPrivateKey(pub2))

	// a public key only, an account key, the current key, or --alg with it are refused
	_, pub3, _ := CreateUserKey(t)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", pub3)
	require.Error(t, err)
	aseed, _, _ := CreateAccountKey(t)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", string(aseed))
	require.Error(t, err)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", string(seed2))
	require.Error(t, err)
	require.Contains(t, err.Error(), "matches the current user key")
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", string(seed2), "--alg", "ed25519")
	require.Error(t, err)
}

func Test_PQ2ReissueUser(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "PQ", "--alg", "mldsa65")
	require.NoError(t, err)
	reloadTestStore(t, ts, "PQ")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U", "--alg", "ed25519")
	require.NoError(t, err)
	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.False(t, nkeys.Algorithm(before.Subject).IsPostQuantum())

	// under a pq account the new key defaults to pq, with a warning
	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "changes algorithm from "+nkeys.AlgEd25519.String())
	require.Contains(t, out.Out+out.Err, "--alg ed25519")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.True(t, nkeys.Algorithm(uc.Subject).IsPostQuantum())
	require.NotEmpty(t, uc.PublicKey)
	sameUserClaimsExceptKey(t, before, uc)
	_, err = ts.Store.DecodeClaim(readUserToken(t, ts, "A", "U"), "A")
	require.NoError(t, err)
	requireUserCreds(t, ts, "A", "U", uc.Subject)
	require.False(t, ts.KeyStore.HasPrivateKey(before.Subject))

	// an ed25519 user under a pq signer is fine
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--alg", "ed25519")
	require.NoError(t, err)
	uc2, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(uc2.Subject))
	require.Empty(t, uc2.PublicKey)
	_, err = ts.Store.DecodeClaim(readUserToken(t, ts, "A", "U"), "A")
	require.NoError(t, err)
	requireUserCreds(t, ts, "A", "U", uc2.Subject)
	require.False(t, ts.KeyStore.HasPrivateKey(uc.Subject))
}

func Test_PQ2ReissueUserClassicalSignerRefusesPQ(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	keys, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)

	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--alg", "mldsa44")
	require.Error(t, err)
	require.Contains(t, err.Error(), "can't sign a post-quantum user")

	// nothing was written
	after, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)
	require.ElementsMatch(t, keys, after)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, before.Subject, uc.Subject)

	// a pq --new-key is refused the same way
	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	seed, err := kp.Seed()
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", string(seed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "can't sign a post-quantum user")
}

func Test_ReissueUserNoAlgChangeWarning(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.NotContains(t, out.Out+out.Err, "changes algorithm")
}

func Test_ReissueUserUnreadableStoreKeepsOldSeed(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	ts.AddUser(t, "A", "V")
	// another user's jwt can't be read
	require.NoError(t, ts.Store.Write([]byte("garbage"), store.Accounts, "A", store.Users, store.JwtName("V")))

	old := ts.GetUserPublicKey(t, "A", "U")
	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "may still use it")
	require.Contains(t, out.Out+out.Err, "O/A/V")
	require.True(t, ts.KeyStore.HasPrivateKey(old))

	// a --new-key can't be checked either, so it's refused
	seed, _, _ := CreateUserKey(t)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", string(seed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "unable to check")
}

func Test_ReissueUserUnloadableOperatorKeepsOldSeed(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	// an operator under the store root that can't be loaded
	bad := filepath.Join(GetConfig().StoreRoot, "BAD")
	require.NoError(t, os.MkdirAll(bad, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(bad, store.NSCFile), []byte("garbage"), 0o600))

	old := ts.GetUserPublicKey(t, "A", "U")
	out, err := ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "unable to load operator \"BAD\"")
	require.True(t, ts.KeyStore.HasPrivateKey(old))
}

func Test_ReissueUserNewKeyRefusals(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	ts.AddUser(t, "A", "V")
	before := ts.GetUserPublicKey(t, "A", "U")

	// a public key whose seed is in the keystore is not looked up
	_, _, kp := CreateUserKey(t)
	_, err := ts.KeyStore.Store(kp)
	require.NoError(t, err)
	pub, err := kp.PublicKey()
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", pub)
	require.Error(t, err)
	require.Contains(t, err.Error(), "seed")

	// another user's key is refused
	vk := ts.GetUserPublicKey(t, "A", "V")
	vseed, err := ts.KeyStore.GetSeed(vk)
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueUserCmd(), "--account", "A", "--name", "U", "--new-key", vseed)
	require.Error(t, err)
	require.Contains(t, err.Error(), "already used by O/A/V")

	// -K with a user key is refused
	useed, err := ts.KeyStore.GetSeed(before)
	require.NoError(t, err)
	_, err = ExecuteCmd(HoistRootFlags(createReIssueUserCmd()), "--account", "A", "--name", "U", "-K", useed)
	require.Error(t, err)
	require.Contains(t, err.Error(), "keytype")

	require.Equal(t, before, ts.GetUserPublicKey(t, "A", "U"))
}
