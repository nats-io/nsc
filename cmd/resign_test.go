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
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
)

// nextSecond waits until the unix second changes, so a re-signed JWT has a new iat
func nextSecond() {
	now := time.Now().Unix()
	for time.Now().Unix() == now {
		time.Sleep(10 * time.Millisecond)
	}
}

// sameAccountClaims requires a and b to be equal except for iat, jti and issuer
func sameAccountClaims(t *testing.T, a, b *jwt.AccountClaims) {
	t.Helper()
	x, y := *a, *b
	x.IssuedAt, y.IssuedAt = 0, 0
	x.ID, y.ID = "", ""
	x.Issuer, y.Issuer = "", ""
	require.Equal(t, x, y)
}

// sameUserClaims requires a and b to be equal except for iat, jti, issuer and issuer account
func sameUserClaims(t *testing.T, a, b *jwt.UserClaims) {
	t.Helper()
	x, y := *a, *b
	x.IssuedAt, y.IssuedAt = 0, 0
	x.ID, y.ID = "", ""
	x.Issuer, y.Issuer = "", ""
	x.IssuerAccount, y.IssuerAccount = "", ""
	require.Equal(t, x, y)
}

func readUserToken(t *testing.T, ts *TestStore, account, user string) string {
	t.Helper()
	d, err := ts.Store.Read(store.Accounts, account, store.Users, store.JwtName(user))
	require.NoError(t, err)
	return strings.TrimSpace(string(d))
}

// addOperatorSK adds a generated signing key to the operator and returns it
func addOperatorSK(t *testing.T, ts *TestStore) string {
	t.Helper()
	before, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
	require.NoError(t, err)
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	for _, sk := range oc.SigningKeys {
		if !before.SigningKeys.Contains(sk) {
			return sk
		}
	}
	t.Fatal("no new operator signing key")
	return ""
}

// addAccountSK adds a generated unscoped signing key to the account and returns it
func addAccountSK(t *testing.T, ts *TestStore, account string) string {
	t.Helper()
	before, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", account, "--sk", "generate")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	for sk := range ac.SigningKeys {
		if !before.SigningKeys.Contains(sk) {
			return sk
		}
	}
	t.Fatal("no new account signing key")
	return ""
}

func Test_EditResignFlagCountsAsEdit(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")

	_, err := ExecuteCmd(createEditOperatorCmd(), "--resign")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--resign")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditUserCmd(), "--name", "U", "--resign")
	require.NoError(t, err)

	// -K alone is still not an edit
	out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--name", "U", "-K", ts.GetAccountPublicKey(t, "A"))
	require.Error(t, err)
	require.Contains(t, out.Err, "specify an edit option")
}

func Test_EditAccountResignRefresh(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	_, err := ExecuteCmd(createEditAccount(), "--name", "A", "--wildcard-exports=false", "--disallow-bearer")
	require.NoError(t, err)

	before, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.False(t, before.Limits.WildcardExports)
	require.True(t, before.Limits.DisallowBearer)

	nextSecond()
	out, err := ExecuteCmd(createEditAccount(), "--name", "A", "--resign")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "re-signed account")

	after, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Greater(t, after.IssuedAt, before.IssuedAt)
	require.NotEqual(t, before.ID, after.ID)
	require.Equal(t, before.Issuer, after.Issuer)
	sameAccountClaims(t, before, after)
}

func Test_EditAccountResignToOperatorSK(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	sk := addOperatorSK(t, ts)

	before, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, ts.GetOperatorPublicKey(t), before.Issuer)

	_, err = ExecuteCmd(HoistRootFlags(createEditAccount()), "--name", "A", "--resign", "-K", sk)
	require.NoError(t, err)
	after, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk), after.Issuer)
	sameAccountClaims(t, before, after)

	// refresh keeps the signing key
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--resign")
	require.NoError(t, err)
	after, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk), after.Issuer)

	// a key that isn't the operator's is refused
	seed, _, _ := CreateOperatorKey(t)
	_, err = ExecuteCmd(HoistRootFlags(createEditAccount()), "--name", "A", "--resign", "-K", string(seed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not a current key of operator")
}

func Test_EditAccountResignWithoutIssuerSeed(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	sk := addOperatorSK(t, ts)

	opk := ts.GetOperatorPublicKey(t)
	require.NoError(t, ts.KeyStore.Remove(opk))

	// the operator signing key is available, but a refresh never falls back to it
	_, err := ExecuteCmd(createEditAccount(), "--name", "A", "--resign")
	require.Error(t, err)
	require.Contains(t, err.Error(), opk)
	require.Contains(t, err.Error(), "-K")
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, opk, ac.Issuer)

	_, err = ExecuteCmd(HoistRootFlags(createEditAccount()), "--name", "A", "--resign", "-K", sk)
	require.NoError(t, err)
}

func Test_EditUserResignRefresh(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")

	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	oldToken := readUserToken(t, ts, "A", "U")

	nextSecond()
	out, err := ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "U", "--resign")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "re-signed user")

	after, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Greater(t, after.IssuedAt, before.IssuedAt)
	require.Equal(t, before.Issuer, after.Issuer)
	require.Equal(t, before.IssuerAccount, after.IssuerAccount)
	sameUserClaims(t, before, after)

	// the creds file has the new jwt
	token := readUserToken(t, ts, "A", "U")
	require.NotEqual(t, oldToken, token)
	creds, err := os.ReadFile(ts.KeyStore.CalcUserCredsPath("A", "U"))
	require.NoError(t, err)
	require.Contains(t, string(creds), token)
	require.NotContains(t, string(creds), oldToken)
}

func Test_EditUserResignToSKAndBack(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	sk := addAccountSK(t, ts, "A")
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, ac.Subject, before.Issuer)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "U", "--resign", "-K", sk)
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk), uc.Issuer)
	require.Equal(t, ac.Subject, uc.IssuerAccount)
	sameUserClaims(t, before, uc)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "U", "--resign", "-K", ac.Subject)
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, ac.Subject, uc.Issuer)
	require.Empty(t, uc.IssuerAccount)
	sameUserClaims(t, before, uc)

	// a key that isn't the account's is refused
	seed, _, _ := CreateAccountKey(t)
	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "U", "--resign", "-K", string(seed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not an authorized signer")
}

func Test_EditUserResignWithoutIssuerSeed(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	sk := addAccountSK(t, ts, "A")

	apk := ts.GetAccountPublicKey(t, "A")
	require.NoError(t, ts.KeyStore.Remove(apk))

	// the account signing key is available, but a refresh never falls back to it
	_, err := ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "U", "--resign")
	require.Error(t, err)
	require.Contains(t, err.Error(), apk)
	require.Contains(t, err.Error(), "-K")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, apk, uc.Issuer)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "U", "--resign", "-K", sk)
	require.NoError(t, err)
}

func Test_EditUserResignScopeRules(t *testing.T) {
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

	// scoped -> scoped refresh is fine
	_, err = ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "S", "--resign")
	require.NoError(t, err)

	// scoped -> unscoped is allowed with a warning, for the principal and for an unscoped signing key
	for _, k := range []string{ac.Subject, unscoped} {
		_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "--resign", "-K", "r")
		require.NoError(t, err)
		out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "--resign", "-K", k)
		require.NoError(t, err)
		require.Contains(t, out.Out+out.Err, "full access to the account")
		uc, err := ts.Store.ReadUserClaim("A", "S")
		require.NoError(t, err)
		require.Equal(t, store.CanonicalKeyID(k), uc.Issuer)
	}

	// unscoped user with default permissions -> scoped key is refused by the existing check
	out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "N", "--resign", "-K", scoped)
	require.Error(t, err)
	require.Contains(t, out.Err, "scoped users require no permissions or limits set")
	uc, err := ts.Store.ReadUserClaim("A", "N")
	require.NoError(t, err)
	require.Equal(t, ac.Subject, uc.Issuer)

}

func Test_EditUserResignUnknownIssuerCountsAsScoped(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	scoped := addAccountSK(t, ts, "A")
	_, err := ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", scoped, "--role", "r")
	require.NoError(t, err)
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "S", "-K", "r")
	require.NoError(t, err)
	// the user's signer is removed from the account
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-sk", scoped)
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	// a refresh with the removed key is refused
	_, err = ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "S", "--resign")
	require.Error(t, err)
	require.Contains(t, err.Error(), "-K")

	// moving it to an unscoped key is allowed, with a warning
	out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "--resign", "-K", ac.Subject)
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "full access to the account")
}

func Test_EditUserResignRevoked(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")
	_, err := ExecuteCmd(createRevokeUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "U", "--resign")
	require.NoError(t, err)
}

func Test_EditOperatorResign(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	sk := addOperatorSK(t, ts)

	before, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)

	nextSecond()
	out, err := ExecuteCmd(createEditOperatorCmd(), "--resign")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "re-signed operator")
	after, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Greater(t, after.IssuedAt, before.IssuedAt)
	require.Equal(t, before.Subject, after.Issuer)
	x, y := *before, *after
	x.IssuedAt, y.IssuedAt = 0, 0
	x.ID, y.ID = "", ""
	require.Equal(t, x, y)

	// the operator is self-signed: its signing key can't be the issuer
	_, err = ExecuteCmd(HoistRootFlags(createEditOperatorCmd()), "--resign", "-K", sk)
	require.Error(t, err)
	require.Contains(t, err.Error(), "self-signed")
	after, err = ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, before.Subject, after.Issuer)

	// without the identity seed the refresh fails
	require.NoError(t, ts.KeyStore.Remove(before.Subject))
	_, err = ExecuteCmd(createEditOperatorCmd(), "--resign")
	require.Error(t, err)
	require.Contains(t, err.Error(), before.Subject)
}

func Test_PQ2EditUserResignWithPQAccountSK(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "PQ", "--alg", "mldsa65")
	require.NoError(t, err)
	reloadTestStore(t, ts, "PQ")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	sk := addAccountSK(t, ts, "A")
	require.True(t, nkeys.Algorithm(store.CanonicalKeyID(sk)).IsPostQuantum())

	before, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "U", "--resign", "-K", sk)
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk), uc.Issuer)
	require.Equal(t, ac.Subject, uc.IssuerAccount)
	sameUserClaims(t, before, uc)

	// the stored jwt verifies against the account
	_, err = ts.Store.DecodeClaim(readUserToken(t, ts, "A", "U"), "A")
	require.NoError(t, err)

	// and a refresh keeps the pq signing key
	_, err = ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "U", "--resign")
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk), uc.Issuer)
}

func Test_EditAccountResignKeepsJetStreamLimits(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	ts.AddAccount(t, "B")
	_, err := ExecuteCmd(createEditAccount(), "--name", "A", "--js-mem-storage", "10M", "--js-disk-storage", "20M",
		"--js-streams", "5", "--js-consumer", "10", "--js-max-ack-pending", "100")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "B", "--js-tier", "3", "--js-disk-storage", "1G", "--js-streams", "2")
	require.NoError(t, err)

	for _, n := range []string{"A", "B"} {
		before, err := ts.Store.ReadAccountClaim(n)
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditAccount(), "--name", n, "--resign")
		require.NoError(t, err)
		after, err := ts.Store.ReadAccountClaim(n)
		require.NoError(t, err)
		sameAccountClaims(t, before, after)
	}
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, int64(5), ac.Limits.Streams)
	require.Equal(t, int64(100), ac.Limits.MaxAckPending)
	ac, err = ts.Store.ReadAccountClaim("B")
	require.NoError(t, err)
	require.Equal(t, int64(2), ac.Limits.JetStreamTieredLimits["R3"].Streams)
}

func Test_EditAccountResignInteractiveJetStream(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	// with an operator signing key a signer prompt would be shown
	addOperatorSK(t, ts)
	before, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	inputs := []interface{}{
		false, // add signing key?
		"-1",  // max connections
		"-1",  // max leaf node connections
		"-1",  // max data
		"-1",  // max exports
		"-1",  // max imports
		"-1",  // max payload
		"-1",  // max subscriptions
		true,  // set JetStream limits?
		"0",   // edit tier (0 global)
		"10M", // max mem storage
		"20M", // max disk storage
		"5",   // max streams
		"10",  // max consumers
		"1M",  // max mem stream bytes
		"2M",  // max disk stream bytes
		"100", // max ack pending
		false, // require max bytes
		"0",   // valid from (start)
		"0",   // valid until (expiry)
		false, // add tags?
		"",    // description
		"",    // info url
		false, // enable context tracing?
	}
	_, err = ExecuteInteractiveCmd(createEditAccount(), inputs, "--name", "A", "--resign")
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, before.Issuer, ac.Issuer)
	require.Equal(t, int64(5), ac.Limits.Streams)
	require.Equal(t, int64(100), ac.Limits.MaxAckPending)
}

func Test_EditUserResignInteractiveStrict(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	sk1 := addAccountSK(t, ts, "A")
	sk2 := addAccountSK(t, ts, "A")
	_, err := ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "U", "-K", sk1)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--require-signing-keys")
	require.NoError(t, err)

	// two signing keys would prompt for a signer, a refresh keeps the issuer
	// subs, start, expiry, add tags
	inputs := []interface{}{"-1", "0", "0", false}
	_, err = ExecuteInteractiveCmd(createEditUserCmd(), inputs, "--account", "A", "--name", "U", "--resign")
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk1), uc.Issuer)

	// without any signer seed the error is the re-sign's, not the prompt's
	require.NoError(t, ts.KeyStore.Remove(sk1))
	require.NoError(t, ts.KeyStore.Remove(sk2))
	_, err = ExecuteInteractiveCmd(createEditUserCmd(), inputs, "--account", "A", "--name", "U", "--resign")
	require.Error(t, err)
	require.NotContains(t, err.Error(), "no signing keys available")
	require.Contains(t, err.Error(), "-K")
}

func Test_EditOperatorResignInteractive(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	// with a signing key a signer prompt would be shown
	addOperatorSK(t, ts)
	before, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)

	// valid from, valid until, add tags, acc jwt server, add service url, system account, add signing key
	inputs := []interface{}{"0", "0", false, "", false, false, false}
	_, err = ExecuteInteractiveCmd(createEditOperatorCmd(), inputs, "--resign")
	require.NoError(t, err)
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, before.Subject, oc.Issuer)
}

func Test_EditAccountResignManaged(t *testing.T) {
	as, m := RunTestAccountServer(t)
	defer as.Close()
	ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
	defer ts.Done(t)
	_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)

	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--resign")
	require.Error(t, err)
	require.Contains(t, err.Error(), "operator service")
	require.Contains(t, err.Error(), "-K")

	_, err = ExecuteCmd(HoistRootFlags(createEditAccount()), "--name", "A", "--resign", "-K", ts.GetAccountPublicKey(t, "A"))
	require.NoError(t, err)
}

func Test_PQ2EditAccountResignPQOperator(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "PQ", "--alg", "mldsa65")
	require.NoError(t, err)
	reloadTestStore(t, ts, "PQ")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)

	before, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.True(t, nkeys.Algorithm(oc.Subject).IsPostQuantum())
	require.Equal(t, oc.Subject, store.CanonicalKeyID(before.Issuer))

	nextSecond()
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--resign")
	require.NoError(t, err)
	after, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Greater(t, after.IssuedAt, before.IssuedAt)
	require.Equal(t, before.Issuer, after.Issuer)
	sameAccountClaims(t, before, after)

	// the stored jwt verifies against the operator
	d, err := ts.Store.Read(store.Accounts, "A", store.JwtName("A"))
	require.NoError(t, err)
	_, err = ts.Store.DecodeClaim(strings.TrimSpace(string(d)), "")
	require.NoError(t, err)
	require.True(t, oc.DidSign(after))
}
