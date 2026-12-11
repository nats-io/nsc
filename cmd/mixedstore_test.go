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
	"strings"
	"testing"

	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
)

// mixedUser is a user of the mixed store and the account that issued it
type mixedUser struct {
	account, name string
}

// mixedUsers are the users of newMixedStore. accounts:
//   - C is classic: ed25519 identity and signing key
//   - H is hybrid: ed25519 identity and a post-quantum signing key
//   - P is post-quantum: ml-dsa-44 identity and signing key
var mixedUsers = []mixedUser{
	{"C", "c-id"}, {"C", "c-sk"},
	{"H", "h-id"}, {"H", "h-sk"},
	{"P", "p-id"}, {"P", "p-sk"},
}

// misplacedUsers are moved to the users directory of another account
var misplacedUsers = map[string]string{
	"p-sk": "C", // a post-quantum user in the classic account
	"c-sk": "H", // a classic user in the hybrid account
	"h-sk": "P", // a user signed by a post-quantum key in the post-quantum account
}

// newMixedStore makes operator O with a post-quantum key, the accounts and
// users of mixedUsers, and moves the users of misplacedUsers to the users
// directory of another account. It returns the accounts directory of O.
func newMixedStore(t *testing.T) (*TestStore, string) {
	ts := NewEmptyStore(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")

	for _, a := range []struct{ name, alg, skAlg string }{
		{"C", "ed25519", "ed25519"},
		{"H", "ed25519", "mldsa44"},
		{"P", "mldsa44", "mldsa44"},
	} {
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", a.name, "--alg", a.alg)
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditAccount(), "--name", a.name, "--sk", "generate", "--alg", a.skAlg)
		require.NoError(t, err)
	}

	for _, u := range mixedUsers {
		ac, err := ts.Store.ReadAccountClaim(u.account)
		require.NoError(t, err)
		require.Len(t, ac.SigningKeys, 1)
		signer := ac.Subject
		if strings.HasSuffix(u.name, "-sk") {
			signer = store.CanonicalKeyID(ac.SigningKeys.Keys()[0])
		}
		// a user has the algorithm of the key that signs it
		alg := "ed25519"
		if nkeys.Algorithm(signer).IsPostQuantum() {
			alg = "mldsa44"
		}
		_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", u.account, "--name", u.name, "--alg", alg, "-K", signer)
		require.NoError(t, err)
		uc, err := ts.Store.ReadUserClaim(u.account, u.name)
		require.NoError(t, err)
		require.Equal(t, signer, uc.Issuer)
	}

	accounts := filepath.Join(ts.GetStoresRoot(), "O", store.Accounts)
	for user, to := range misplacedUsers {
		from := userAccount(user)
		require.NoError(t, os.Rename(
			filepath.Join(accounts, from, store.Users, store.JwtName(user)),
			filepath.Join(accounts, to, store.Users, store.JwtName(user))))
	}
	return ts, accounts
}

func userAccount(name string) string {
	for _, u := range mixedUsers {
		if u.name == name {
			return u.account
		}
	}
	return ""
}

// requireMixedUsers checks that every user of mixedUsers is in its account
func requireMixedUsers(t *testing.T, s *store.Store) {
	for _, u := range mixedUsers {
		uc, err := s.ReadUserClaim(u.account, u.name)
		require.NoError(t, err, "%s/%s", u.account, u.name)
		require.Equal(t, u.name, uc.Name)
		for _, a := range []string{"C", "H", "P"} {
			if a != u.account {
				require.False(t, s.Has(store.Accounts, a, store.Users, store.JwtName(u.name)), "%s in %s", u.name, a)
			}
		}
	}
}

func Test_MigrateMixedAlgorithmsMisplacedUsers(t *testing.T) {
	ts, accounts := newMixedStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OO", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "OO")

	out, err := ExecuteCmd(createMigrateCmd(), "--operator-dir", filepath.Join(ts.GetStoresRoot(), "O"))
	require.NoError(t, err)
	for user, to := range misplacedUsers {
		require.Contains(t, out.Out+out.Err, filepath.Join(accounts, to, store.Users, store.JwtName(user)))
	}
	requireMixedUsers(t, ts.Store)

	// the migrated store is valid
	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)
}

func Test_FixMixedAlgorithmsMisplacedUsers(t *testing.T) {
	ts, _ := newMixedStore(t)
	defer ts.Done(t)

	// fix reads the jwts and the keys, and writes a new store and keystore
	keys := store.GetKeysDir()
	out := filepath.Join(ts.Dir, "fixed")
	_, err := ExecuteCmd(createFixCmd(), "--in", filepath.Join(ts.GetStoresRoot(), "O"), "--in", keys, "--out", out)
	require.NoError(t, err)

	s, err := store.LoadStore(filepath.Join(out, "operators", "O"))
	require.NoError(t, err)
	requireMixedUsers(t, s)

	// every key is in the new keystore, a post-quantum one in its shard
	require.Equal(t, filepath.Join(out, "keys"), store.GetKeysDir())
	ks := store.NewKeyStore("O")
	var ids []string
	for _, a := range []string{"C", "H", "P"} {
		ac, err := s.ReadAccountClaim(a)
		require.NoError(t, err)
		ids = append(ids, ac.Subject)
		for _, k := range ac.SigningKeys.Keys() {
			ids = append(ids, store.CanonicalKeyID(k))
		}
	}
	for _, u := range mixedUsers {
		uc, err := s.ReadUserClaim(u.account, u.name)
		require.NoError(t, err)
		ids = append(ids, uc.Subject)
	}
	for _, id := range ids {
		require.True(t, ks.HasPrivateKey(id), id)
		pq := nkeys.Algorithm(id).IsPostQuantum()
		require.Equal(t, pq, strings.Contains(ks.GetKeyPath(id), string(filepath.Separator)+"PQ2"+string(filepath.Separator)), id)
	}
}
