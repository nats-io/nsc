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
	"github.com/nats-io/nsc/v2/cmd/store"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nkeys"

	cli "github.com/nats-io/cliprompts/v2"
	"github.com/nats-io/jwt/v2"
	"github.com/stretchr/testify/require"
)

func Test_EditUser(t *testing.T) {
	ts := NewTestStore(t, "edit user")
	defer ts.Done(t)

	ts.AddUser(t, "A", "a")
	ts.AddUser(t, "B", "b")
	ts.AddUser(t, "B", "bb")

	tests := CmdTests{
		{createEditUserCmd(), []string{"edit", "user"}, nil, []string{"specify an edit option"}, true},
		{createEditUserCmd(), []string{"edit", "user", "--tag", "A", "--account", "A"}, []string{"edited user \"a\""}, nil, false},
		{createEditUserCmd(), []string{"edit", "user", "--conn-type", "MQTT", "--rm-conn-type", "LEAFNODE", "--account", "A"}, []string{"added connection type MQTT", "added connection type MQTT"}, nil, false},
		{createEditUserCmd(), []string{"edit", "user", "--conn-type", "LEAFNODE_WS", "--account", "A"}, []string{"added connection type LEAFNODE_WS"}, nil, false},
		{createEditUserCmd(), []string{"edit", "user", "--conn-type", "MQTT_WS", "--account", "A"}, []string{"added connection type MQTT_WS"}, nil, false},
		{createEditUserCmd(), []string{"edit", "user", "--tag", "B", "--account", "B"}, nil, []string{"user name is required"}, true},
		{createEditUserCmd(), []string{"edit", "user", "--tag", "B", "--account", "B", "--name", "bb"}, []string{"edited user \"bb\""}, nil, false},
	}

	tests.Run(t, "root", "edit")
}

func Test_EditUserInteractive(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddUser(t, "A", "U")

	inputs := []interface{}{"-1", "2018-01-01", "2050-01-01", false}
	cli.LogFn = t.Log
	_, err := ExecuteInteractiveCmd(createEditUserCmd(), inputs)
	require.NoError(t, err)

	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)

	start, err := ParseExpiry("2018-01-01")
	require.NoError(t, err)
	require.Equal(t, start, uc.NotBefore)

	expire, err := ParseExpiry("2050-01-01")
	require.NoError(t, err)
	require.Equal(t, expire, uc.Expires)
	require.Nil(t, uc.Resp)
}

func Test_EditUserAccountRequired(t *testing.T) {
	ts := NewTestStore(t, "edit user")
	defer ts.Done(t)

	ts.AddUser(t, "A", "a")
	ts.AddUser(t, "B", "b")
	require.NoError(t, GetConfig().SetAccount(""))
	_, err := ExecuteCmd(createEditUserCmd(), []string{"--tag", "A"}...)
	require.Error(t, err)
	require.Contains(t, err.Error(), "account is required")
}

func Test_EditUser_Tag(t *testing.T) {
	ts := NewTestStore(t, "edit user")
	defer ts.Done(t)

	ts.AddUser(t, "A", "a")
	_, err := ExecuteCmd(createEditUserCmd(), []string{"--tag", "A,B,C"}...)
	require.NoError(t, err)

	cc, err := ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)

	require.Len(t, cc.Tags, 3)
	require.ElementsMatch(t, cc.Tags, []string{"a", "b", "c"})

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--rm-tag", "A,B"}...)
	require.NoError(t, err)

	cc, err = ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)

	require.Len(t, cc.Tags, 1)
	require.ElementsMatch(t, cc.Tags, []string{"c"})

}

func Test_EditUser_Pubs(t *testing.T) {
	ts := NewTestStore(t, "edit user")
	defer ts.Done(t)

	ts.AddUser(t, "A", "a")

	_, err := ExecuteCmd(createEditUserCmd(), []string{"--allow-pub", "a,b", "--allow-pubsub", "c", "--deny-pub", "foo", "--deny-pubsub", "bar"}...)
	require.NoError(t, err)

	cc, err := ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)
	require.ElementsMatch(t, cc.Pub.Allow, []string{"a", "b", "c"})
	require.ElementsMatch(t, cc.Sub.Allow, []string{"c"})
	require.ElementsMatch(t, cc.Pub.Deny, []string{"foo", "bar"})
	require.ElementsMatch(t, cc.Sub.Deny, []string{"bar"})

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--rm", "c,bar"}...)
	require.NoError(t, err)
	cc, err = ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)

	require.ElementsMatch(t, cc.Pub.Allow, []string{"a", "b"})
	require.Len(t, cc.Sub.Allow, 0)
	require.ElementsMatch(t, cc.Pub.Deny, []string{"foo"})
	require.Len(t, cc.Sub.Deny, 0)
}

func Test_EditUser_Src(t *testing.T) {
	ts := NewTestStore(t, "edit user")
	defer ts.Done(t)

	ts.AddUser(t, "A", "a")

	_, err := ExecuteCmd(createEditUserCmd(), []string{"--source-network", "192.0.2.0/24,192.0.1.0/8"}...)
	require.NoError(t, err)

	cc, err := ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)
	require.ElementsMatch(t, cc.Src, []string{"192.0.2.0/24", "192.0.1.0/8"})

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--rm-source-network", "192.0.2.0/24"}...)
	require.NoError(t, err)

	cc, err = ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)
	require.ElementsMatch(t, cc.Src, []string{"192.0.1.0/8"})
}

func Test_EditUser_Times(t *testing.T) {
	ts := NewTestStore(t, "edit user")
	defer ts.Done(t)

	ts.AddUser(t, "A", "a")

	_, err := ExecuteCmd(createEditUserCmd(), []string{"--time", "16:04:05-17:04:09", "--time", "18:04:05-19:04:09", "--locale", "America/New_York"}...)
	require.NoError(t, err)

	cc, err := ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)

	require.ElementsMatch(t, cc.Times, []jwt.TimeRange{
		{Start: "16:04:05", End: "17:04:09"},
		{Start: "18:04:05", End: "19:04:09"}})
	require.Equal(t, "America/New_York", cc.Locale)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--rm-time", "16:04:05", "--locale", ""}...)
	require.NoError(t, err)

	cc, err = ts.Store.ReadUserClaim("A", "a")
	require.NoError(t, err)
	require.NotNil(t, cc)
	require.ElementsMatch(t, cc.Times, []jwt.TimeRange{
		{Start: "18:04:05", End: "19:04:09"}})
	require.Equal(t, "UTC", cc.Locale)
}

func Test_EditUserSK(t *testing.T) {
	ts := NewTestStore(t, "O")
	t.Log(ts.Dir)

	s, p, _ := CreateAccountKey(t)
	ts.AddAccount(t, "A")
	_, err := ExecuteCmd(HoistRootFlags(createEditAccount()), []string{"--name", "A", "--sk", p}...)
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Contains(t, ac.SigningKeys, p)

	ts.AddUser(t, "A", "U")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, uc.Issuer, ac.Subject)
	require.Empty(t, uc.IssuerAccount)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), []string{"-n", "U", "--allow-pub", "foo", "-K", string(s)}...)
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, uc.Issuer, store.CanonicalKeyID(p))
	require.Equal(t, uc.IssuerAccount, ac.Subject)
}

func Test_EditUserAddedWithSK(t *testing.T) {
	ts := NewTestStore(t, "O")
	t.Log(ts.Dir)

	s, p, sk := CreateAccountKey(t)
	ts.AddAccount(t, "A")
	_, err := ExecuteCmd(HoistRootFlags(createEditAccount()), []string{"--name", "A", "--sk", p}...)
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Contains(t, ac.SigningKeys, p)

	ts.AddUserWithSigner(t, "A", "U", sk)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, uc.Issuer, store.CanonicalKeyID(p))
	require.Equal(t, uc.IssuerAccount, ac.Subject)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), []string{"-n", "U", "--allow-pub", "foo", "-K", string(s)}...)
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, uc.Issuer, store.CanonicalKeyID(p))
	require.Equal(t, uc.IssuerAccount, ac.Subject)
}

func Test_EditUser_Payload(t *testing.T) {
	ts := NewTestStore(t, "edit user")
	defer ts.Done(t)

	ts.AddUser(t, "A", "U")

	_, err := ExecuteCmd(createEditUserCmd(), []string{"--payload", "1000"}...)
	require.NoError(t, err)

	cc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotNil(t, cc)
	require.Equal(t, int64(1000), cc.Limits.Payload)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--payload", "-1"}...)
	require.NoError(t, err)

	cc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotNil(t, cc)
	require.Equal(t, int64(jwt.NoLimit), cc.Limits.Payload)
}

func Test_EditUserResponsePermissions(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	_, err := ExecuteCmd(CreateAddUserCmd(), []string{"U", "--max-responses", "100", "--response-ttl", "2ms"}...)
	require.NoError(t, err)

	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotNil(t, uc.Resp)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--max-responses", "1000", "--response-ttl", "4ms"}...)
	require.NoError(t, err)

	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotNil(t, uc.Resp)
	require.Equal(t, 1000, uc.Resp.MaxMsgs)
	d, _ := time.ParseDuration("4ms")
	require.Equal(t, d, uc.Resp.Expires)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--rm-response-perms"}...)
	require.NoError(t, err)

	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Nil(t, uc.Resp)
}

func Test_EditUserResponsePermissions2(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	_, err := ExecuteCmd(CreateAddUserCmd(), []string{"U", "--allow-pub-response", "--response-ttl", "2ms"}...)
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotNil(t, uc.Resp)
	require.Equal(t, 1, uc.Resp.MaxMsgs)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"U", "--allow-pub-response=100", "--response-ttl", "2ms"}...)
	require.NoError(t, err)

	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.NotNil(t, uc.Resp)
	require.Equal(t, 100, uc.Resp.MaxMsgs)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--rm-response-perms"}...)
	require.NoError(t, err)

	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Nil(t, uc.Resp)
}

func Test_EditUserBearerToken(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	_, err := ExecuteCmd(CreateAddUserCmd(), "U")
	require.NoError(t, err)

	u, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.False(t, u.BearerToken)

	out, err := ExecuteCmd(createEditUserCmd(), "--name", "U", "--bearer")
	require.NoError(t, err)
	require.Contains(t, out.Out, "changed bearer to true")

	u, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.True(t, u.BearerToken)

	out, err = ExecuteCmd(createEditUserCmd(), "--name", "U", "--bearer=false")
	require.NoError(t, err)
	require.Contains(t, out.Out, "ignoring change to bearer - value is already false")

	u, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.False(t, u.BearerToken)
}

func Test_EditUserWithSigningKeyOnly(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	// create a signing key
	kp, err := nkeys.CreateAccount(nkeys.AlgEd25519)
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(kp)
	require.NoError(t, err)
	pk, err := kp.PublicKey()
	require.NoError(t, err)
	require.True(t, ts.KeyStore.HasPrivateKey(pk))

	ts.AddAccount(t, "A")
	_, err = ExecuteCmd(createEditAccount(), []string{"--sk", pk}...)
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.NotNil(t, ac)
	require.NoError(t, ts.KeyStore.Remove(ac.Subject))
	require.False(t, ts.KeyStore.HasPrivateKey(ac.Subject))

	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), []string{"--name", "AAA"}...)
	require.NoError(t, err)
	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), []string{"--name", "AAA", "--payload", "5"}...)
	require.NoError(t, err)

	claim, err := ts.Store.ReadUserClaim("A", "AAA")
	require.NoError(t, err)
	require.Equal(t, claim.Limits.Payload, int64(5))
	require.NotEmpty(t, claim.IssuerAccount)
	require.NotEqual(t, claim.Issuer, claim.IssuerAccount)
	require.Equal(t, claim.Issuer, store.CanonicalKeyID(pk))
}

func Test_EditUserWithSigningKeyInteractive(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	// create a signing key
	kp, err := nkeys.CreateAccount(nkeys.AlgEd25519)
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(kp)
	require.NoError(t, err)
	pk, err := kp.PublicKey()
	require.NoError(t, err)
	require.True(t, ts.KeyStore.HasPrivateKey(pk))

	ts.AddAccount(t, "A")
	_, err = ExecuteCmd(createEditAccount(), []string{"--sk", pk}...)
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.NotNil(t, ac)
	require.True(t, ts.KeyStore.HasPrivateKey(ac.Subject))

	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), []string{"--name", "AAA"}...)
	require.NoError(t, err)

	inputs := []interface{}{1, "5", "0", "0", false}
	cmd := createEditUserCmd()
	HoistRootFlags(cmd)
	_, err = ExecuteInteractiveCmd(cmd, inputs, "--name", "AAA")
	require.NoError(t, err)

	claim, err := ts.Store.ReadUserClaim("A", "AAA")
	require.NoError(t, err)
	require.Equal(t, claim.Limits.Payload, int64(5))
	require.NotEmpty(t, claim.IssuerAccount)
	require.NotEqual(t, claim.Issuer, claim.IssuerAccount)
	require.Equal(t, claim.Issuer, store.CanonicalKeyID(pk))
}

func Test_EditUserSk(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	sk, err := nkeys.CreateAccount(nkeys.AlgEd25519)
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(sk)
	require.NoError(t, err)
	pSk, err := sk.PublicKey()
	require.NoError(t, err)

	_, err = ExecuteCmd(createEditAccount(), []string{"--sk", pSk}...)
	require.NoError(t, err)

	ts.AddUserWithSigner(t, "A", "u", sk)
	uc, err := ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	require.Equal(t, uc.Issuer, store.CanonicalKeyID(pSk))

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--tag", "foo"}...)
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "u")
	require.NoError(t, err)
	require.Equal(t, uc.Issuer, store.CanonicalKeyID(pSk))
}

func Test_EditUserSubs(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, int64(-1), uc.Subs)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--subs", "100"}...)
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, int64(100), uc.Subs)
	require.NoError(t, err)
}

func Test_EditUserData(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, int64(-1), uc.Limits.Data)

	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), []string{"--data", "1Kib"}...)
	require.NoError(t, err)
	uc, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, int64(1024), uc.Limits.Data)
	require.NoError(t, err)
}

func Test_EditUserConnection(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	_, err := ExecuteCmd(createEditUserCmd(), []string{"--conn-type", "hello"}...)
	require.Error(t, err)

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--conn-type", jwt.ConnectionTypeInProcess}...)
	require.NoError(t, err)
}

func Test_EditUserConnectionCase(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	akp, err := ts.KeyStore.GetKeyPair(ac.Subject)
	require.NoError(t, err)

	claim, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)

	// add lower case conn type - this is prevented now, but worked in the past
	claim.AllowedConnectionTypes.Add(strings.ToLower(jwt.ConnectionTypeStandard))
	token, err := claim.Encode(akp)
	require.NoError(t, err)

	err = ts.Store.Write([]byte(token), store.Accounts, "A", store.Users, store.JwtName("U"))
	require.NoError(t, err)

	claim, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Len(t, claim.AllowedConnectionTypes, 1)
	require.Contains(t, claim.AllowedConnectionTypes, strings.ToLower(jwt.ConnectionTypeStandard))

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--conn-type", strings.ToLower(jwt.ConnectionTypeMqtt)}...)
	require.NoError(t, err)

	claim, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Len(t, claim.AllowedConnectionTypes, 2)
	require.Contains(t, claim.AllowedConnectionTypes, jwt.ConnectionTypeMqtt)
	// we expect the set fixed it
	require.Contains(t, claim.AllowedConnectionTypes, jwt.ConnectionTypeStandard)
}

func Test_EditUserConnectionDeleteCase(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "U")

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	akp, err := ts.KeyStore.GetKeyPair(ac.Subject)
	require.NoError(t, err)

	claim, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)

	// add lower case conn type - this is prevented now, but worked in the past
	claim.AllowedConnectionTypes.Add(strings.ToLower(jwt.ConnectionTypeStandard))
	token, err := claim.Encode(akp)
	require.NoError(t, err)

	err = ts.Store.Write([]byte(token), store.Accounts, "A", store.Users, store.JwtName("U"))
	require.NoError(t, err)

	claim, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Len(t, claim.AllowedConnectionTypes, 1)
	require.Contains(t, claim.AllowedConnectionTypes, strings.ToLower(jwt.ConnectionTypeStandard))

	_, err = ExecuteCmd(createEditUserCmd(), []string{"--rm-conn-type", jwt.ConnectionTypeStandard}...)
	require.NoError(t, err)

	claim, err = ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Len(t, claim.AllowedConnectionTypes, 0)
}

func Test_EditUserScopedToUnscopedSigner(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	_, err := ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Len(t, ac.SigningKeys, 1)
	var scoped string
	for k := range ac.SigningKeys {
		scoped = k
	}
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", scoped, "--subs", "5", "--role", "r")
	require.NoError(t, err)

	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	var unscoped string
	for k := range ac.SigningKeys {
		if k != scoped {
			unscoped = k
		}
	}
	require.NotEmpty(t, unscoped)

	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "S", "-K", "r")
	require.NoError(t, err)

	// an edit with the scoped key keeps it scoped
	out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "--tag", "x", "-K", "r")
	require.NoError(t, err)
	require.NotContains(t, out.Out+out.Err, "was scoped")

	// moving to a non-scoped signing key with no permissions is allowed, with a warning
	out, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "--tag", "y", "-K", unscoped)
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "full access to the account")
	uc, err := ts.Store.ReadUserClaim("A", "S")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(unscoped), uc.Issuer)
	require.True(t, uc.HasEmptyPermissions())

	// back to the scoped key, then to an unscoped key with permissions
	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "-K", "r", "--rm-tag", "x")
	require.NoError(t, err)
	// setting permissions explicitly with the unscoped key is allowed
	out, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "--allow-pub", "foo", "-K", unscoped)
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "its own permissions apply instead of the scope")
	uc, err = ts.Store.ReadUserClaim("A", "S")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(unscoped), uc.Issuer)
	require.Equal(t, jwt.StringList{"foo"}, uc.Pub.Allow)
}

func Test_EditUserWithoutKeyNeverFallsBack(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	_, err := ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	var scoped string
	for k := range ac.SigningKeys {
		scoped = k
	}
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", scoped, "--allow-pub", "a.>", "--role", "r")
	require.NoError(t, err)
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "S", "-K", "r")
	require.NoError(t, err)

	// with the issuer's seed local, an edit without -K keeps the issuer
	out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "S", "--tag", "keep")
	require.NoError(t, err, out.Err)
	uc, err := ts.Store.ReadUserClaim("A", "S")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(scoped), uc.Issuer)

	// without the issuer's seed, the edit fails instead of signing with the principal key
	require.NoError(t, ts.KeyStore.Remove(scoped))
	for _, args := range [][]string{{"--subs", "10"}, {"--payload", "100"}, {"--conn-type", "STANDARD"}, {"--tag", "x"}} {
		out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), append([]string{"--account", "A", "--name", "S"}, args...)...)
		require.Error(t, err, args)
		require.Contains(t, out.Err, "is not in the keystore - pass -K", args)
		uc, err := ts.Store.ReadUserClaim("A", "S")
		require.NoError(t, err)
		require.Equal(t, store.CanonicalKeyID(scoped), uc.Issuer, args)
		require.Equal(t, jwt.TagList{"keep"}, uc.Tags, args)
	}
}

func Test_EditUserWithoutKeyIssuerRotatedOut(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")

	_, err := ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	sk := ac.SigningKeys.Keys()[0]
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "U", "-K", sk)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-sk", sk)
	require.NoError(t, err)

	// the issuer's seed is local but it is no longer a key of the account
	out, err := ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "U", "--tag", "x")
	require.Error(t, err)
	require.Contains(t, out.Err, "pass -K <key>")
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(sk), uc.Issuer)
	require.Empty(t, uc.Tags)

	// naming a current key moves it
	_, err = ExecuteCmd(HoistRootFlags(createEditUserCmd()), "--account", "A", "--name", "U", "--tag", "x", "-K", ac.Subject)
	require.NoError(t, err)
}
