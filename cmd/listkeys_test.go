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
	"encoding/json"
	"fmt"
	"testing"

	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
)

func Test_ListKeysDefault(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd())
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "O", ts.GetOperatorPublicKey(t)))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
}

func Test_listKeysOperatorOnly(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd(), "--operator")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "O", ts.GetOperatorPublicKey(t)))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
}

func Test_listKeysAccountOnly(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd(), "--accounts")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "O", ts.GetOperatorPublicKey(t)))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
}

func Test_ListKeysUserOnly(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd(), "--users")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "O", ts.GetOperatorPublicKey(t)))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
}

func Test_ListKeysOther(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	_, pk, kp := CreateOperatorKey(t)
	_, err := ts.KeyStore.Store(kp)
	require.NoError(t, err)

	out, err := ExecuteCmd(createListKeysCmd(), "--all", "--not-referenced")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "O", ts.GetOperatorPublicKey(t)))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "?", store.CanonicalKeyID(pk)))
}

func Test_ListKeysFilter(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	opk := ts.GetOperatorPublicKey(t)

	out, err := ExecuteCmd(createListKeysCmd(), "--all", "--filter", opk[:10])
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "O", opk))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
}

func Test_ListKeysNoKeyStore(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	old := store.KeyStorePath
	store.KeyStorePath = ts.KeysDir
	_, err := ExecuteCmd(createListKeysCmd())
	require.Error(t, err)
	require.Equal(t, err.Error(), fmt.Sprintf("keystore `%s` does not exist", ts.KeysDir))
	store.KeyStorePath = old
}

func Test_listKeysAuthorizationXKey(t *testing.T) {
	skipIfFIPS(t, skipReasonFIPSCurve)
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	_, uPK, _ := CreateUserKey(t)
	_, err := ExecuteCmd(createEditAuthorizationCallout(), "--auth-user", uPK, "--curve", "generate")
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	xPK := ac.Authorization.XKey
	require.NotEmpty(t, xPK)
	xID := store.CanonicalKeyID(xPK)

	out, err := ExecuteCmd(createListKeysCmd(), "-A")
	require.NoError(t, err)
	stdout := StripTableDecorations(out.Out)
	require.Contains(t, stdout, xID)

	_, err = ExecuteCmd(createEditAuthorizationCallout(), "--rm-curve")
	require.NoError(t, err)

	out, err = ExecuteCmd(createListKeysCmd(), "-A")
	require.NoError(t, err)
	stdout = StripTableDecorations(out.Out)
	require.NotContains(t, stdout, xID)

	out, err = ExecuteCmd(createListKeysCmd(), "--not-referenced")
	require.NoError(t, err)
	stdout = StripTableDecorations(out.Out)
	require.Contains(t, stdout, xID)
}

func Test_ListKeysJson(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd(), "--json")
	require.NoError(t, err)

	opk := ts.GetOperatorPublicKey(t)
	apk := ts.GetAccountPublicKey(t, "A")
	upk := ts.GetUserPublicKey(t, "A", "U")

	var keys []keyForJson
	require.NoError(t, json.Unmarshal([]byte(out.Out), &keys))

	require.Len(t, keys, 3)

	require.Equal(t, "O", keys[0].Key.Name)
	require.Equal(t, opk, keys[0].Key.Pub)
	require.Equal(t, "operator", keys[0].ExpectedKind)
	require.Equal(t, "", keys[0].Seed)

	require.Equal(t, "A", keys[1].Key.Name)
	require.Equal(t, apk, keys[1].Key.Pub)
	require.Equal(t, "account", keys[1].ExpectedKind)
	require.Equal(t, "", keys[1].Seed)

	require.Equal(t, "U", keys[2].Key.Name)
	require.Equal(t, upk, keys[2].Key.Pub)
	require.Equal(t, "user", keys[2].ExpectedKind)
	require.Equal(t, "", keys[2].Seed)
}

func Test_ListKeysShowSeeds(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd(), "--show-seeds")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.Contains(t, stderr, "Seeds Keys")
	require.Contains(t, stderr, "Private Key")
	require.Contains(t, stderr, "Signing Key")

	// Seeds should start with S (seed prefix)
	opk := ts.GetOperatorPublicKey(t)
	opSeed, err := ts.KeyStore.GetSeed(opk)
	require.NoError(t, err)
	require.Contains(t, stderr, opSeed)
}

func Test_ListKeysShowSeedsNoKeyPath(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")

	// Add a user without storing the key locally to get a key with no path
	_, upk, _ := CreateUserKey(t)
	_, err := ExecuteCmd(CreateAddUserCmd(), "--name", "U", "--public-key", upk)
	require.NoError(t, err)

	out, err := ExecuteCmd(createListKeysCmd(), "--show-seeds")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	// The user key without a stored seed should show [!]
	require.Contains(t, stderr, "[!]")
	require.Contains(t, stderr, "seed is not stored")
}

func Test_ListKeysAll(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd(), "--all")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "O", ts.GetOperatorPublicKey(t)))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
}

func Test_ListKeysAccountFlag(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddAccount(t, "B")
	ts.AddUser(t, "A", "UA")
	ts.AddUser(t, "B", "UB")

	out, err := ExecuteCmd(createListKeysCmd(), "--account", "B")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	// Should show B's keys but not A's user
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "B", ts.GetAccountPublicKey(t, "B")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "UB", ts.GetUserPublicKey(t, "B", "UB")))
	require.NotContains(t, stderr, ts.GetUserPublicKey(t, "A", "UA"))
}

func Test_ListKeysUserFlag(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U1")
	ts.AddUser(t, "A", "U2")

	out, err := ExecuteCmd(createListKeysCmd(), "--user", "U1")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "U1", ts.GetUserPublicKey(t, "A", "U1")))
	require.NotContains(t, stderr, ts.GetUserPublicKey(t, "A", "U2"))
}

func Test_ListKeysSeedsAndNotReferencedError(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	_, err := ExecuteCmd(createListKeysCmd(), "--show-seeds", "--not-referenced")
	require.Error(t, err)
	require.Contains(t, err.Error(), "specify one of --show-seeds or --not-referenced")
}

func Test_ListKeysMultipleAccounts(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddAccount(t, "B")
	ts.AddAccount(t, "C")

	out, err := ExecuteCmd(createListKeysCmd(), "--accounts")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "B", ts.GetAccountPublicKey(t, "B")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "C", ts.GetAccountPublicKey(t, "C")))
}

func Test_ListKeysWithSigningKey(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")

	// Add a signing key to the account
	out, err := ExecuteCmd(createEditAccount(), "--sk", "generate")
	require.NoError(t, err)
	_ = out

	out, err = ExecuteCmd(createListKeysCmd(), "--accounts")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	// Account key should be present
	require.Contains(t, stderr, ts.GetAccountPublicKey(t, "A"))
	// There should be a signing key marker (*)
	// The signing key row should have * in the Signing Key column
	require.Contains(t, stderr, "Signing Key")
}

func Test_ListKeysJsonNotReferenced(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")

	_, pk, kp := CreateOperatorKey(t)
	_, err := ts.KeyStore.Store(kp)
	require.NoError(t, err)

	out, err := ExecuteCmd(createListKeysCmd(), "--json", "--not-referenced")
	require.NoError(t, err)

	var keys []keyForJson
	require.NoError(t, json.Unmarshal([]byte(out.Out), &keys))

	require.Len(t, keys, 1)
	require.Equal(t, "?", keys[0].Key.Name)
	require.Equal(t, store.CanonicalKeyID(pk), keys[0].Key.Pub)
}

func Test_ListKeysJsonFilter(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	opk := ts.GetOperatorPublicKey(t)

	out, err := ExecuteCmd(createListKeysCmd(), "--json", "--all", "--filter", opk[:10])
	require.NoError(t, err)

	var keys []keyForJson
	require.NoError(t, json.Unmarshal([]byte(out.Out), &keys))

	require.Len(t, keys, 1)
	require.Equal(t, opk, keys[0].Key.Pub)
}

func Test_ListKeysCurveFlag(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	// --curve is an alias for --users, so it should show user keys
	out, err := ExecuteCmd(createListKeysCmd(), "--curve")
	require.NoError(t, err)
	stderr := StripTableDecorations(out.Out)

	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "O", ts.GetOperatorPublicKey(t)))
	require.NotContains(t, stderr, fmt.Sprintf("%s %s *", "A", ts.GetAccountPublicKey(t, "A")))
	require.Contains(t, stderr, fmt.Sprintf("%s %s *", "U", ts.GetUserPublicKey(t, "A", "U")))
}

func TestListKeysJsonWithSeeds(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	out, err := ExecuteCmd(createListKeysCmd(), "--json", "--show-seeds")
	require.NoError(t, err)

	opk := ts.GetOperatorPublicKey(t)
	opSeed, err := ts.KeyStore.GetSeed(opk)
	require.NoError(t, err)

	apk := ts.GetAccountPublicKey(t, "A")
	apkSeed, err := ts.KeyStore.GetSeed(apk)
	require.NoError(t, err)

	upk := ts.GetUserPublicKey(t, "A", "U")
	upkSeed, err := ts.KeyStore.GetSeed(upk)
	require.NoError(t, err)

	var keys []keyForJson
	require.NoError(t, json.Unmarshal([]byte(out.Out), &keys))

	require.Len(t, keys, 3)

	require.Equal(t, "O", keys[0].Key.Name)
	require.Equal(t, opk, keys[0].Key.Pub)
	require.Equal(t, "operator", keys[0].ExpectedKind)
	require.Equal(t, opSeed, keys[0].Seed)

	require.Equal(t, "A", keys[1].Key.Name)
	require.Equal(t, apk, keys[1].Key.Pub)
	require.Equal(t, "account", keys[1].ExpectedKind)
	require.Equal(t, apkSeed, keys[1].Seed)

	require.Equal(t, "U", keys[2].Key.Name)
	require.Equal(t, upk, keys[2].Key.Pub)
	require.Equal(t, "user", keys[2].ExpectedKind)
	require.Equal(t, upkSeed, keys[2].Seed)
}

func Test_ListKeysBadKeyFile(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	// the account's key file holds another key's seed
	apk := ts.GetAccountPublicKey(t, "A")
	ts.writeOtherSeed(t, apk)

	out, err := ExecuteCmd(createListKeysCmd())
	require.NoError(t, err)
	require.Contains(t, StripTableDecorations(out.Out), fmt.Sprintf("%s %s BAD", "A", apk))
}

func Test_SignerSkipsBadKeyFile(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	// the account's key file holds another key's seed, it can't sign
	apk := ts.GetAccountPublicKey(t, "A")
	ts.writeOtherSeed(t, apk)

	// the bad file is not offered as a signer, rather than being used and
	// rejected for not matching
	_, err := ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U")
	require.ErrorContains(t, err, "unable to resolve any of the following signing keys")
	require.ErrorContains(t, err, apk)
	require.False(t, ts.Store.Has(store.Accounts, "A", store.Users, store.JwtName("U")))
}
