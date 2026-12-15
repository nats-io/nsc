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
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
)

// addScopedSk adds a scoped signing key to account and returns its public key.
func addScopedSk(t *testing.T, ts *TestStore, account string, args ...string) string {
	t.Helper()
	before, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditSkopedSkCmd(), append([]string{"--account", account, "--sk", "generate"}, args...)...)
	require.NoError(t, err)
	after, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	for _, k := range after.SigningKeys.Keys() {
		if !before.SigningKeys.Contains(k) {
			return k
		}
	}
	t.Fatal("no new signing key")
	return ""
}

func readScope(t *testing.T, ts *TestStore, account, key string) *jwt.UserScope {
	t.Helper()
	ac, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	s, ok := ac.SigningKeys.GetScope(key)
	require.True(t, ok, "key %s not found", key)
	us, ok := s.(*jwt.UserScope)
	require.True(t, ok)
	require.NotNil(t, us)
	return us
}

// copySk runs edit signing-key --copy and returns the new key.
func copySk(t *testing.T, ts *TestStore, account string, args ...string) string {
	t.Helper()
	before, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditSkopedSkCmd(), append([]string{"--account", account}, args...)...)
	require.NoError(t, err)
	after, err := ts.Store.ReadAccountClaim(account)
	require.NoError(t, err)
	require.Len(t, after.SigningKeys, len(before.SigningKeys)+1)
	for _, k := range after.SigningKeys.Keys() {
		if !before.SigningKeys.Contains(k) {
			return k
		}
	}
	t.Fatal("no new signing key")
	return ""
}

func Test_EditScopedSkCopyHelp(t *testing.T) {
	out, err := ExecuteCmd(createEditSkopedSkCmd(), "--help")
	require.NoError(t, err)
	for _, s := range []string{"--copy", "--alg", "--role", "nsc edit signing-key --account <n> --copy <key|role>"} {
		require.Contains(t, out.Out, s)
	}
}

func Test_EditScopedSkCopy(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	old := addScopedSk(t, ts, "A", "--role", "r1", "--description", "the desc",
		"--allow-pub", "a.>,b.>", "--deny-sub", "c.>", "--allow-pub-response", "--conn-type", "STANDARD,LEAFNODE",
		"--source-network", "10.0.0.0/8", "--time", "08:00:00-17:00:00", "--locale", "UTC",
		"--subs", "7", "--data", "1kib", "--payload", "512", "--bearer")
	src := readScope(t, ts, "A", old)
	require.NotEmpty(t, src.Template.Pub.Allow)
	require.NotNil(t, src.Template.Resp)

	out, err := ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", old, "--role", "r1-copy")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Len(t, ac.SigningKeys, 2)
	var nk string
	for _, k := range ac.SigningKeys.Keys() {
		if k != old {
			nk = k
		}
	}
	require.NotEmpty(t, nk)
	require.Contains(t, out.Out+out.Err, store.CanonicalKeyID(nk))
	require.Contains(t, out.Out+out.Err, "copy of the scope of")
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(nk))

	cp := readScope(t, ts, "A", nk)
	require.Equal(t, src.Template, cp.Template)
	require.Equal(t, "the desc", cp.Description)
	require.Equal(t, "r1-copy", cp.Role)
	require.Equal(t, nk, cp.Key)
	// old key unchanged
	require.Equal(t, src, readScope(t, ts, "A", old))

	// the new seed is stored
	kp, err := ts.KeyStore.GetKeyPair(nk)
	require.NoError(t, err)
	require.NotNil(t, kp)
	seed, err := kp.Seed()
	require.NoError(t, err)
	require.NotEmpty(t, seed)

	// edit the original's slices: the copy doesn't change
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", old,
		"--allow-pub", "z.>", "--rm", "a.>", "--rm-conn-type", "LEAFNODE", "--rm-source-network", "10.0.0.0/8", "--subs", "9")
	require.NoError(t, err)
	edited := readScope(t, ts, "A", old)
	require.NotEqual(t, src.Template, edited.Template)
	require.Equal(t, cp, readScope(t, ts, "A", nk))

	// a user issued by the copy gets its template
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "U", "-K", nk)
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, nk, uc.Issuer)
}

func Test_EditScopedSkCopyRole(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	old := addScopedSk(t, ts, "A", "--role", "r1", "--allow-sub", "x")

	nk := copySk(t, ts, "A", "--copy", old, "--role", "r2")
	require.Equal(t, "r2", readScope(t, ts, "A", nk).Role)
	require.Equal(t, "r1", readScope(t, ts, "A", old).Role)
	require.Equal(t, readScope(t, ts, "A", old).Template, readScope(t, ts, "A", nk).Template)

	// an empty --role clears it on the copy
	nk2 := copySk(t, ts, "A", "--copy", old, "--role", "")
	require.Equal(t, "", readScope(t, ts, "A", nk2).Role)

	// the source can be named by role
	nk3 := copySk(t, ts, "A", "--copy", "r2", "--role", "r3")
	require.Equal(t, "r3", readScope(t, ts, "A", nk3).Role)
	require.Equal(t, readScope(t, ts, "A", nk).Template, readScope(t, ts, "A", nk3).Template)
}

func Test_EditScopedSkCopyPQAccount(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	old := addScopedSk(t, ts, "A", "--role", "r", "--allow-pub", "p.>", "--description", "d")
	require.True(t, nkeys.Algorithm(old).IsPostQuantum())
	oldID := store.CanonicalKeyID(old)
	require.NotEqual(t, old, oldID)

	// by canonical id, algorithm follows the account
	out, err := ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", oldID, "--role", "r-pq")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	var pq string
	for _, k := range ac.SigningKeys.Keys() {
		if k != old {
			pq = k
		}
	}
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(pq))
	require.Contains(t, out.Out+out.Err, store.CanonicalKeyID(pq))
	require.Contains(t, out.Out+out.Err, pq)
	cp := readScope(t, ts, "A", pq)
	require.Equal(t, readScope(t, ts, "A", old).Template, cp.Template)
	require.Equal(t, "d", cp.Description)
	require.Equal(t, "r-pq", cp.Role)
	kp, err := ts.KeyStore.GetKeyPair(pq)
	require.NoError(t, err)
	require.NotNil(t, kp)

	// ed25519 on a pq account is allowed
	ed := copySk(t, ts, "A", "--copy", old, "--alg", "ed25519", "--role", "r-ed")
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(ed))
	require.Equal(t, readScope(t, ts, "A", old).Template, readScope(t, ts, "A", ed).Template)
	kp, err = ts.KeyStore.GetKeyPair(ed)
	require.NoError(t, err)
	require.NotNil(t, kp)
}

func Test_EditScopedSkCopyPQNeedsPQIssuer(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	old := addScopedSk(t, ts, "A", "--allow-pub", "p.>")

	before, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	keys, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)

	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", old, "--alg", "mldsa44")
	require.Error(t, err)
	require.Contains(t, err.Error(), "re-signed by a post-quantum key")
	require.Contains(t, err.Error(), "nsc edit operator --sk generate")

	after, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, before, after)
	keysAfter, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)
	require.ElementsMatch(t, keys, keysAfter)
}

func Test_EditScopedSkCopyRefused(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	old := addScopedSk(t, ts, "A", "--allow-pub", "p.>")
	_, err := ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	var unscoped string
	for _, k := range ac.SigningKeys.Keys() {
		if k != old {
			unscoped = k
		}
	}
	require.NotEmpty(t, unscoped)
	before, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)

	_, other, _ := CreateAccountKey(t)
	cases := []struct {
		name string
		args []string
		msg  string
	}{
		{"unscoped", []string{"--copy", unscoped}, "is not scoped"},
		{"unknown key", []string{"--copy", other}, "is not a signing key"},
		{"unknown name", []string{"--copy", "nope"}, "is not a signing key"},
		{"principal", []string{"--copy", ac.Subject}, "is not a signing key"},
		{"empty", []string{"--copy", ""}, "requires the scoped signing key to copy"},
		{"generate", []string{"--copy", "generate"}, "requires an existing scoped signing key"},
		{"perm flag", []string{"--copy", old, "--allow-pub", "x"}, "--allow-pub"},
		{"limit flag", []string{"--copy", old, "--subs", "3"}, "--subs"},
		{"conn type", []string{"--copy", old, "--conn-type", "MQTT"}, "--conn-type"},
		{"bearer", []string{"--copy", old, "--bearer"}, "--bearer"},
		{"description", []string{"--copy", old, "--description", "x"}, "--description"},
		{"with --sk", []string{"--copy", old, "--sk", old, "--role", "x"}, "can't be combined with it"},
		{"with argument", []string{old, "--copy", old, "--role", "x"}, "can't be combined with it"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ExecuteCmd(createEditSkopedSkCmd(), append([]string{"--account", "A"}, c.args...)...)
			require.Error(t, err)
			require.Contains(t, err.Error(), c.msg)
			after, err := ts.Store.ReadRawAccountClaim("A")
			require.NoError(t, err)
			require.Equal(t, before, after)
		})
	}
}

func Test_EditScopedSkCopyNeedsNewRole(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	old := addScopedSk(t, ts, "A", "--role", "r", "--allow-pub", "p.>")
	other := addScopedSk(t, ts, "A", "--role", "taken", "--allow-sub", "q.>")
	before, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)

	// the copy can't inherit a role another key uses
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", old)
	require.Error(t, err)
	require.Contains(t, err.Error(), "--copy requires --role <role>")

	// nor take one another key uses
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", old, "--role", "taken")
	require.Error(t, err)
	require.Contains(t, err.Error(), `role "taken" is already used by signing key "`+store.CanonicalKeyID(other)+`"`)

	after, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, before, after)

	// a source without a role can be copied without one
	norole := addScopedSk(t, ts, "A", "--allow-pub", "n.>")
	nk := copySk(t, ts, "A", "--copy", norole)
	require.Equal(t, "", readScope(t, ts, "A", nk).Role)
}

func Test_SignerSharedRoleAsksForKey(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	// keys can share a role through plain edits; the role then doesn't name one
	narrow := addScopedSk(t, ts, "A", "--role", "r", "--allow-sub", "ro.>")
	wide := addScopedSk(t, ts, "A", "--role", "r", "--allow-pubsub", ">")

	out, err := ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "U", "-K", "r")
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err, `role "r" is held by 2 signing keys`)
	require.Contains(t, out.Out+out.Err, "pass the public key or ID of the one to use")
	_, err = ts.Store.ReadUserClaim("A", "U")
	require.Error(t, err)

	// naming the key works
	for i, k := range []string{narrow, store.CanonicalKeyID(wide)} {
		name := fmt.Sprintf("U%d", i)
		_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", name, "-K", k)
		require.NoError(t, err)
		uc, err := ts.Store.ReadUserClaim("A", name)
		require.NoError(t, err)
		require.Equal(t, store.CanonicalKeyID(k), store.CanonicalKeyID(uc.Issuer))
	}
}

func Test_KeysByRoleOrder(t *testing.T) {
	ac := jwt.NewAccountClaims(func() string { _, pk, _ := CreateAccountKey(t); return pk }())
	var eds, pqs []string
	for i := 0; i < 4; i++ {
		_, pk, _ := CreateAccountKey(t)
		eds = append(eds, pk)
		kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		pub, err := kp.PublicKey()
		require.NoError(t, err)
		pqs = append(pqs, pub)
	}
	for _, k := range append(append([]string{}, eds...), pqs...) {
		s := jwt.NewUserScope()
		s.Key = k
		s.Role = "r"
		ac.SigningKeys.AddScopedSigner(s)
	}
	other := jwt.NewUserScope()
	_, other.Key, _ = CreateAccountKey(t)
	other.Role = "x"
	ac.SigningKeys.AddScopedSigner(other)
	ac.SigningKeys.Add(func() string { _, pk, _ := CreateAccountKey(t); return pk }())

	byID := func(a, b string) int { return strings.Compare(store.CanonicalKeyID(a), store.CanonicalKeyID(b)) }
	want := append(append([]string{}, eds...), pqs...)
	slices.SortFunc(want, byID)
	for i := 0; i < 5; i++ {
		require.Equal(t, want, keysByRole(ac, "r"))
	}
	require.Equal(t, []string{other.Key}, keysByRole(ac, "x"))
	require.Empty(t, keysByRole(ac, "none"))
}

func Test_EditScopedSkSharedRoleEditRefused(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	old := addScopedSk(t, ts, "A", "--role", "r", "--allow-pub", "p.>")
	nk := addScopedSk(t, ts, "A", "--role", "r", "--allow-pub", "p.>")
	before, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)

	for _, args := range [][]string{
		{"--sk", "r", "--subs", "3"},
		{"--role", "r", "--subs", "3"},
		{"r", "--subs", "3"},
	} {
		_, err := ExecuteCmd(createEditSkopedSkCmd(), append([]string{"--account", "A"}, args...)...)
		require.Error(t, err, "%v", args)
		require.Contains(t, err.Error(), `role "r" is held by 2 signing keys`)
		require.Contains(t, err.Error(), old)
		require.Contains(t, err.Error(), nk)
		require.Contains(t, err.Error(), "pass the public key or ID of the one to use")
	}
	after, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, before, after)

	// a role held by one key still works
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", nk, "--role", "r2")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", "r2", "--subs", "3")
	require.NoError(t, err)
	require.Equal(t, int64(3), readScope(t, ts, "A", nk).Template.Subs)
	require.Equal(t, int64(-1), readScope(t, ts, "A", old).Template.Subs)
}

func Test_EditScopedSkCopySourceByRole(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	old := addScopedSk(t, ts, "A", "--role", "r", "--allow-pub", "p.>")

	// the source's seed isn't needed
	require.NoError(t, ts.KeyStore.Remove(old))
	nk := copySk(t, ts, "A", "--copy", "r", "--role", "r2")
	require.Equal(t, readScope(t, ts, "A", old).Template, readScope(t, ts, "A", nk).Template)

	// a role shared through a plain edit is ambiguous as a source
	_, err := ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", nk, "--role", "r")
	require.NoError(t, err)
	before, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", "r")
	require.Error(t, err)
	require.Contains(t, err.Error(), `role "r" is held by 2 signing keys`)
	after, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, before, after)
}

func Test_EditScopedSkCopyStoreFailureRemovesSeed(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	old := addScopedSk(t, ts, "A", "--allow-pub", "p.>")
	keys, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)

	// make the account jwt unwritable so storing the claim fails
	fp := filepath.Join(ts.Store.Dir, store.Accounts, "A", store.JwtName("A"))
	require.NoError(t, os.Chmod(fp, 0400))
	defer os.Chmod(fp, 0600)

	// the os words the error differently ("permission denied", "Access is denied")
	_, werr := os.OpenFile(fp, os.O_WRONLY, 0)
	var perr *fs.PathError
	require.ErrorAs(t, werr, &perr)

	out, err := ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", old)
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err, perr.Err.Error())
	require.NotContains(t, out.Out+out.Err, "added signing key")
	keysAfter, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)
	require.ElementsMatch(t, keys, keysAfter)
}

func Test_EditScopedSkCopyPQManagedHint(t *testing.T) {
	as, m := RunTestAccountServer(t)
	defer as.Close()
	ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
	defer ts.Done(t)
	_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.NoError(t, err)
	old := addScopedSk(t, ts, "A", "--allow-pub", "p.>")
	keys, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)

	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", old, "--alg", "mldsa44")
	require.Error(t, err)
	require.Contains(t, err.Error(), "re-signed by a post-quantum key")
	require.Contains(t, err.Error(), "managed store")
	require.Contains(t, err.Error(), "nsc reissue account --alg mldsa44")
	keysAfter, err := ts.KeyStore.AllKeys()
	require.NoError(t, err)
	require.ElementsMatch(t, keys, keysAfter)
}

func Test_EditScopedSkCopyManagedPushFailureKeepsSeed(t *testing.T) {
	as, m := RunTestAccountServer(t)
	ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
	defer ts.Done(t)
	_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.NoError(t, err)
	old := addScopedSk(t, ts, "A", "--role", "r", "--allow-pub", "p.>")
	before, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	// the push fails: the account server is gone
	as.Close()
	out, _ := ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--copy", old, "--role", "r2", "--alg", "ed25519")
	require.Contains(t, out.Out+out.Err, "error pushing account")
	require.Contains(t, out.Out+out.Err, "nsc push -a A")

	// the edit is kept locally, so the new key keeps its seed
	after, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Len(t, after.SigningKeys, len(before.SigningKeys)+1)
	for _, k := range after.SigningKeys.Keys() {
		if before.SigningKeys.Contains(k) {
			continue
		}
		require.Equal(t, "r2", readScope(t, ts, "A", k).Role)
		kp, err := ts.KeyStore.GetKeyPair(k)
		require.NoError(t, err)
		require.NotNil(t, kp, "local account jwt lists signing key %s but its seed was removed", k)
	}
}
