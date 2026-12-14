// Copyright 2018-2025 The NATS Authors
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

	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
)

func Test_Migrate(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "a")

	ts.AddAccount(t, "B")
	ts.AddUser(t, "B", "b")

	ts.AddOperator(t, "OO")
	_, err := ExecuteCmd(createMigrateCmd(), []string{"--url", filepath.Join(ts.GetStoresRoot(), "O", "accounts", "A", "A.jwt")}...)
	require.NoError(t, err)

	oos, err := store.LoadStore(filepath.Join(ts.GetStoresRoot(), "OO"))
	require.NoError(t, err)
	_, err = oos.ReadAccountClaim("A")
	require.NoError(t, err)
	_, err = oos.ReadUserClaim("A", "a")
	require.NoError(t, err)
}

func Test_MigrateMany(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "a")
	ts.AddAccount(t, "B")
	ts.AddUser(t, "B", "b")

	ts.AddOperator(t, "OO")
	_, err := ExecuteCmd(createMigrateCmd(), []string{"--operator-dir", filepath.Join(ts.GetStoresRoot(), "O")}...)
	require.NoError(t, err)

	oos, err := store.LoadStore(filepath.Join(ts.GetStoresRoot(), "OO"))
	require.NoError(t, err)
	_, err = oos.ReadAccountClaim("A")
	require.NoError(t, err)
	_, err = oos.ReadUserClaim("A", "a")
	require.NoError(t, err)
	_, err = oos.ReadAccountClaim("B")
	require.NoError(t, err)
	_, err = oos.ReadUserClaim("B", "b")
	require.NoError(t, err)
}

func Test_MigrateSingleInteractive(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "a")
	ts.AddAccount(t, "B")
	ts.AddUser(t, "B", "b")
	ts.AddOperator(t, "OO")

	args := []interface{}{false, filepath.Join(ts.GetStoresRoot(), "O", store.Accounts, "A", "A.jwt")}
	_, err := ExecuteInteractiveCmd(createMigrateCmd(), args)
	require.NoError(t, err)

	oos, err := store.LoadStore(filepath.Join(ts.GetStoresRoot(), "OO"))
	require.NoError(t, err)
	_, err = oos.ReadAccountClaim("A")
	require.NoError(t, err)
	_, err = oos.ReadUserClaim("A", "a")
	require.NoError(t, err)
}

func Test_MigrateManaged(t *testing.T) {
	_, opk, okp := CreateOperatorKey(t)
	as, m := RunTestAccountServerWithOperatorKP(t, okp, TasOpts{Vers: 2})
	defer as.Close()

	// create the managed operator store
	ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
	defer ts.Done(t)

	// add a local operator with account/user
	ts.AddOperator(t, "O")
	ts.AddAccount(t, "A")
	apk := ts.GetAccountPublicKey(t, "A")
	ts.AddUser(t, "A", "U")

	// switch back to managed
	ts.SwitchOperator(t, "T")

	// migrate the local operator
	_, err := ExecuteCmd(createMigrateCmd(), []string{"--operator-dir", filepath.Join(ts.StoreDir, "O")}...)
	require.NoError(t, err)
	require.NotNil(t, m[apk])

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(opk), ac.Issuer)

	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotNil(t, uc)
}

// newMisplacedUserStore makes accounts A and B in operator O, each with a user,
// and moves the user of from into the users directory of to.
func newMisplacedUserStore(t *testing.T, from, to string) (*TestStore, string) {
	ts := NewTestStore(t, "O")
	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "a")
	ts.AddAccount(t, "B")
	ts.AddUser(t, "B", "b")

	src := filepath.Join(ts.GetStoresRoot(), "O", "accounts")
	misplaced := filepath.Join(src, to, "users", strings.ToLower(from)+".jwt")
	require.NoError(t, os.Rename(filepath.Join(src, from, "users", strings.ToLower(from)+".jwt"), misplaced))
	ts.AddOperator(t, "OO")
	return ts, misplaced
}

func Test_MigrateMisplacedUser(t *testing.T) {
	// accounts migrate in name order, A then B
	t.Run("account migrated earlier", func(t *testing.T) {
		// the user of A is in the directory of B
		ts, misplaced := newMisplacedUserStore(t, "A", "B")
		defer ts.Done(t)
		out, err := ExecuteCmd(createMigrateCmd(), "--operator-dir", filepath.Join(ts.GetStoresRoot(), "O"))
		require.NoError(t, err)
		require.Contains(t, out.Out+out.Err, misplaced)
		require.Contains(t, out.Out+out.Err, `filed under account "A", it was in the directory of account "B"`)
		requireMigratedUser(t, ts, "A", "a")
	})

	t.Run("account migrated later", func(t *testing.T) {
		// the user of B is in the directory of A
		ts, misplaced := newMisplacedUserStore(t, "B", "A")
		defer ts.Done(t)
		out, err := ExecuteCmd(createMigrateCmd(), "--operator-dir", filepath.Join(ts.GetStoresRoot(), "O"))
		require.NoError(t, err)
		require.Contains(t, out.Out+out.Err, misplaced)
		require.Contains(t, out.Out+out.Err, `filed under account "B", it was in the directory of account "A"`)
		requireMigratedUser(t, ts, "B", "b")
		requireMigratedUser(t, ts, "A", "a")
	})

	t.Run("account not migrated", func(t *testing.T) {
		// the user of B is in the directory of A, and only A is migrated
		ts, misplaced := newMisplacedUserStore(t, "B", "A")
		defer ts.Done(t)
		out, err := ExecuteCmd(createMigrateCmd(), "--url", filepath.Join(ts.GetStoresRoot(), "O", "accounts", "A", "A.jwt"))
		require.Error(t, err)
		require.Contains(t, out.Out+out.Err, misplaced)
		require.Contains(t, out.Out+out.Err, "is not in the store")
		require.Contains(t, out.Out+out.Err, "1 users migrated, 1 users not migrated")
		requireMigratedUser(t, ts, "A", "a")
		oos, err := store.LoadStore(filepath.Join(ts.GetStoresRoot(), "OO"))
		require.NoError(t, err)
		require.False(t, oos.Has(store.Accounts, "A", store.Users, store.JwtName("b")))
	})
}

func requireMigratedUser(t *testing.T, ts *TestStore, account, user string) {
	oos, err := store.LoadStore(filepath.Join(ts.GetStoresRoot(), "OO"))
	require.NoError(t, err)
	_, err = oos.ReadUserClaim(account, user)
	require.NoError(t, err)
}

func Test_MigrateDuplicateUser(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	ts.AddAccount(t, "B")
	src := filepath.Join(ts.GetStoresRoot(), "O", "accounts")

	// two users of A named u with different keys, one of them in the
	// directory of B
	ts.AddUser(t, "A", "u")
	first, err := ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	dup := filepath.Join(src, "B", "users", "u.jwt")
	require.NoError(t, os.MkdirAll(filepath.Dir(dup), 0o700))
	require.NoError(t, os.Rename(filepath.Join(src, "A", "users", "u.jwt"), dup))
	ts.AddUser(t, "A", "u")
	kept := filepath.Join(src, "A", "users", "u.jwt")

	ts.AddOperator(t, "OO")
	out, err := ExecuteCmd(createMigrateCmd(), "--operator-dir", filepath.Join(ts.GetStoresRoot(), "O"))
	require.NoError(t, err)
	// the duplicate is ignored, both files are listed
	require.Contains(t, out.Out+out.Err, `duplicate user "u" in account "A" ignored`)
	require.Contains(t, out.Out+out.Err, dup)
	require.Contains(t, out.Out+out.Err, kept)

	uc, err := ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	require.NotEqual(t, first.Subject, uc.Subject)
}
