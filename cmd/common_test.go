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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mitchellh/go-homedir"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func TestCommon_ResolvePath(t *testing.T) {
	v := ResolvePath("bar", "foo")
	require.Equal(t, v, "bar", "non defined variable")

	v = ResolvePath("bar", "")
	require.Equal(t, v, "bar", "empty variable")

	require.NoError(t, os.Setenv("foo", "foobar"))
	v = ResolvePath("bar", "foo")
	require.Equal(t, v, "foobar", "env set")
}

func TestCommon_GetOutput(t *testing.T) {
	dir := MakeTempDir(t)
	defer os.RemoveAll(dir)

	type testd struct {
		fp      string
		create  bool
		isError bool
		isDir   bool
	}
	tests := []testd{
		{"--", false, false, false},
		{filepath.Join(dir, "dir"), true, true, true},
		{filepath.Join(dir, "nonExisting"), false, false, false},
		{filepath.Join(dir, "existing"), false, false, false},
	}
	for _, d := range tests {
		if d.isDir {
			require.NoError(t, os.MkdirAll(d.fp, 0777))
		} else if d.create {
			os.Create(d.fp)
		}
		file, err := GetOutput(d.fp)
		if file != nil && d.fp != "--" {
			file.Close()
		}
		if d.isError && err == nil {
			t.Errorf("expected error creating %#q, but didn't", d.fp)
		}
		if !d.isError && err != nil {
			t.Errorf("unexpected error creating %#q: %v", d.fp, err)
		}
	}
}

func createWriteCmd(t *testing.T) *cobra.Command {
	var out string
	cmd := &cobra.Command{
		Use: "test",
		RunE: func(cmd *cobra.Command, args []string) error {
			if IsStdOut(out) {
				if _, err := fmt.Fprintf(cmd.OutOrStdout(), "hello"); err != nil {
					return err
				}
				return nil
			}
			return WriteFile(out, []byte("hello"))
		},
	}
	cmd.Flags().StringVarP(&out, "out", "", "--", "")
	return cmd
}

func Test_WriteDestinations(t *testing.T) {
	out, err := ExecuteCmd(createWriteCmd(t), "--out", "--")
	require.NoError(t, err)
	require.Contains(t, out.Out, "hello")
	dir := MakeTempDir(t)
	fn := filepath.Join(dir, "test.txt")
	_, err = ExecuteCmd(createWriteCmd(t), "--out", fn)
	require.NoError(t, err)
	require.FileExists(t, fn)
	d, err := os.ReadFile(fn)
	require.NoError(t, err)
	require.Contains(t, string(d), "hello")
}

func TestCommon_IsStdOut(t *testing.T) {
	require.True(t, IsStdOut("--"))
	require.False(t, IsStdOut("/tmp/foo.txt"))
}

func TestCommon_ResolveKeyEmpty(t *testing.T) {
	old := KeyPathFlag
	KeyPathFlag = ""

	rkp, err := ResolveKeyFlag()
	KeyPathFlag = old

	require.NoError(t, err)
	require.Nil(t, rkp)
}

func TestCommon_ResolveKeyFromSeed(t *testing.T) {
	seed, p, _ := CreateAccountKey(t)
	old := KeyPathFlag
	KeyPathFlag = string(seed)

	rkp, err := ResolveKeyFlag()
	KeyPathFlag = old

	require.NoError(t, err)

	pp, err := rkp.PublicKey()
	require.NoError(t, err)

	require.Equal(t, pp, p)
}

func TestCommon_ResolveKeyFromFile(t *testing.T) {
	dir := MakeTempDir(t)
	_, p, kp := CreateAccountKey(t)
	old := KeyPathFlag
	KeyPathFlag = StoreKey(t, kp, dir)
	rkp, err := ResolveKeyFlag()
	KeyPathFlag = old

	require.NoError(t, err)

	pp, err := rkp.PublicKey()
	require.NoError(t, err)

	require.Equal(t, pp, p)
}

func TestCommon_ParseNumber(t *testing.T) {
	type testd struct {
		input   string
		output  int64
		isError bool
	}
	tests := []testd{
		{"", 0, false},
		{"0", 0, false},
		{"1000", 1000, false},
		{"1K", 1000, false},
		{"1k", 1000, false},
		{"1M", 1000 * 1000, false},
		{"1m", 1000 * 1000, false},
		{"1G", 1000 * 1000 * 1000, false},
		{"1g", 1000 * 1000 * 1000, false},
		{"1KIB", 1024, false},
		{"1kib", 1024, false},
		{"1MIB", 1024 * 1024, false},
		{"1mib", 1024 * 1024, false},
		{"1GIB", 1024 * 1024 * 1024, false},
		{"1gib", 1024 * 1024 * 1024, false},
		{"32a", 0, true},
	}
	for _, d := range tests {
		v, err := ParseNumber(d.input)
		if err != nil && !d.isError {
			t.Errorf("%s didn't expect error: %v", d.input, err)
			continue
		}
		if err == nil && d.isError {
			t.Errorf("expected error from %s", d.input)
			continue
		}
		if v != d.output {
			t.Errorf("%s expected %d but got %d", d.input, d.output, v)
		}
	}
}

func TestCommon_NKeyValidatorActualKey(t *testing.T) {
	aSeed, _, _ := CreateAccountKey(t)
	fn := NKeyValidator(nkeys.PrefixByteAccount)
	require.NoError(t, fn(string(aSeed)))

	oSeed, _, _ := CreateOperatorKey(t)
	require.Error(t, fn(string(oSeed)))
}

func TestCommon_NKeyValidatorKeyInFile(t *testing.T) {
	dir := MakeTempDir(t)
	aSeed, _, _ := CreateAccountKey(t)
	oSeed, _, _ := CreateOperatorKey(t)

	require.NoError(t, WriteFile(filepath.Join(dir, "as.nk"), aSeed))
	require.NoError(t, WriteFile(filepath.Join(dir, "os.nk"), oSeed))

	fn := NKeyValidator(nkeys.PrefixByteAccount)
	require.NoError(t, fn(filepath.Join(dir, "as.nk")))

	require.Error(t, fn(filepath.Join(dir, "os.nk")))
}

func TestCommon_LoadFromURL(t *testing.T) {
	v := "1,2,3"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, v)
	}))
	defer ts.Close()

	d, err := LoadFromURL(ts.URL)
	require.NoError(t, err)
	require.Equal(t, v, string(d))
}

func TestCommon_LoadFromURLTimeout(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Second * 6)
	}))
	defer ts.Close()

	_, err := LoadFromURL(ts.URL)
	require.Error(t, err)
	require.Contains(t, err.Error(), "Timeout exceeded")
}

func TestCommon_IsValidDir(t *testing.T) {
	d := MakeTempDir(t)
	require.NoError(t, IsValidDir(d))

	tp := filepath.Join(d, "foo")
	err := IsValidDir(tp)
	require.Error(t, err)
	require.True(t, os.IsNotExist(err))

	err = os.WriteFile(tp, []byte("hello"), 0600)
	require.NoError(t, err)
	err = IsValidDir(tp)
	require.Error(t, err)
	require.Equal(t, "not a directory", err.Error())
}

func TestCommon_MaybeMakeDir(t *testing.T) {
	d := MakeTempDir(t)
	dir := filepath.Join(d, "foo")
	_, err := os.Stat(dir)
	require.True(t, os.IsNotExist(err))
	err = MaybeMakeDir(dir)
	require.NoError(t, err)
	require.DirExists(t, dir)

	// test no fail if exists
	err = MaybeMakeDir(dir)
	require.NoError(t, err)
}

func TestCommon_MaybeMakeDir_FileExists(t *testing.T) {
	d := MakeTempDir(t)
	fp := filepath.Join(d, "foo")
	err := WriteFile(fp, []byte("hello"))
	require.NoError(t, err)

	err = MaybeMakeDir(fp)
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not a dir")
}

func TestCommon_Read(t *testing.T) {
	d := MakeTempDir(t)
	dir := filepath.Join(d, "foo", "bar", "baz")
	err := MaybeMakeDir(dir)
	require.NoError(t, err)

	fp := filepath.Join(dir, "..", "..", "foo.txt")
	err = WriteFile(fp, []byte("hello"))
	require.NoError(t, err)

	require.DirExists(t, dir)
	require.FileExists(t, filepath.Join(d, "foo", "foo.txt"))
	data, err := Read(fp)
	require.NoError(t, err)
	require.Equal(t, "hello", string(data))
}

func TestCommon_WriteJSON(t *testing.T) {
	d := MakeTempDir(t)
	fp := filepath.Join(d, "foo")

	n := struct {
		Name string `json:"name"`
	}{}
	n.Name = "test"

	err := WriteJson(fp, n)
	require.NoError(t, err)

	v, err := Read(fp)
	require.NoError(t, err)
	require.JSONEq(t, `{"name": "test"}`, string(v))
}

func TestCommon_ReadJSON(t *testing.T) {
	d := MakeTempDir(t)
	fp := filepath.Join(d, "foo")
	err := WriteFile(fp, []byte(`{"name": "test"}`))
	require.NoError(t, err)

	n := struct {
		Name string `json:"name"`
	}{}

	err = ReadJson(fp, &n)
	require.NoError(t, err)
	require.Equal(t, "test", n.Name)
}

func TestCommon_AbbrevHomePaths(t *testing.T) {
	require.Equal(t, "", AbbrevHomePaths(""))
	require.Equal(t, "/foo/bar", AbbrevHomePaths("/foo/bar"))
	v, err := homedir.Dir()
	if err != nil {
		require.Equal(t, "~/bar", AbbrevHomePaths(filepath.Join(v, "bar")))
	}
}

func Test_NKeyValidator(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	oSeed, opk, _ := CreateOperatorKey(t)
	aSeed, pk, _ := CreateAccountKey(t)
	asf := filepath.Join(ts.Dir, "account_seed_file.nk")
	require.NoError(t, os.WriteFile(asf, aSeed, 0700))
	pkf := filepath.Join(ts.Dir, "account_public_file.nk")
	require.NoError(t, os.WriteFile(pkf, []byte(pk), 0700))
	nff := filepath.Join(ts.Dir, "not_exist.nk")

	var keyTests = []struct {
		arg string
		ok  bool
	}{
		{asf, true},
		{pkf, true},
		{nff, false},
		{ts.Dir, false},
		{string(aSeed), true},
		{string(aSeed), true},
		{pk, true},
		{string(oSeed), false},
		{opk, false},
		{"", false},
		{"foo", false},
	}

	fun := NKeyValidator(nkeys.PrefixByteAccount)
	for i, kt := range keyTests {
		err := fun(kt.arg)
		var failed bool
		message := fmt.Sprintf("unexpected error on test %q (%d): %v", kt.arg, i, err)
		if err != nil {
			failed = true
		}
		require.Equal(t, !kt.ok, failed, message)
	}
}

func Test_SeedNKeyValidatorMatching(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	oSeed, opk, _ := CreateOperatorKey(t)
	aSeed, pk, _ := CreateAccountKey(t)
	as1, pk1, _ := CreateAccountKey(t)
	as2, pk2, _ := CreateAccountKey(t)

	validPubs := []string{string(pk), string(pk1)}

	var keyTests = []struct {
		arg string
		ok  bool
	}{
		{string(oSeed), false},
		{"", false},
		{"foo", false},
		{pk, false},
		{pk2, false},
		{opk, false},
		{filepath.Join(ts.Dir, "notexist.nk"), false},
		{string(as2), false},
		{string(aSeed), true},
		{string(as1), true},
	}

	fun := SeedNKeyValidatorMatching(validPubs, nkeys.PrefixByteAccount)
	for i, kt := range keyTests {
		err := fun(kt.arg)
		var failed bool
		message := fmt.Sprintf("unexpected error on test %q (%d): %v", kt.arg, i, err)
		if err != nil {
			failed = true
		}
		require.Equal(t, !kt.ok, failed, message)
	}
}

func TestPushAccount(t *testing.T) {
	_, opk, okp := CreateOperatorKey(t)

	// create an http server to accept the request
	hts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()

		body, err := io.ReadAll(r.Body)
		if err != nil {
			require.NoError(t, err)
		}
		ac, err := jwt.DecodeAccountClaims(string(body))
		require.NoError(t, err)

		token, err := ac.Encode(okp)
		require.NoError(t, err)

		w.Header().Add("Content-Type", "application/jwt")
		w.WriteHeader(200)
		w.Write([]byte(token))
	}))
	defer hts.Close()

	// self sign a jwt
	_, apk, akp := CreateAccountKey(t)
	ac := jwt.NewAccountClaims(apk)
	araw, err := ac.Encode(akp)
	require.NoError(t, err)

	u, err := url.Parse(hts.URL)
	require.NoError(t, err)
	_, sraw, err := PushAccount(u.String(), []byte(araw))
	require.NoError(t, err)
	require.NotNil(t, sraw)

	rawAC, err := jwt.DecodeWithKey(string(sraw), opk)
	require.NoError(t, err)
	ac = rawAC.(*jwt.AccountClaims)
	require.Equal(t, store.CanonicalKeyID(apk), ac.Subject)
	require.Equal(t, store.CanonicalKeyID(opk), ac.Issuer)
}

func TestCommon_IsAccountAvailable(t *testing.T) {
	require.True(t, IsAccountAvailable(http.StatusOK))
	require.False(t, IsAccountAvailable(http.StatusCreated))
	require.False(t, IsAccountAvailable(http.StatusAccepted))
	require.False(t, IsAccountAvailable(http.StatusNotFound))
}

func TestCommon_IsAccountPending(t *testing.T) {
	require.False(t, IsAccountPending(http.StatusOK))
	require.True(t, IsAccountPending(http.StatusCreated))
	require.True(t, IsAccountPending(http.StatusAccepted))
	require.False(t, IsAccountPending(http.StatusMultipleChoices))
	require.False(t, IsAccountPending(http.StatusBadRequest))
}

func TestCommon_LimitToString(t *testing.T) {
	require.Equal(t, "unlimited", limitToString(-1))
	require.Equal(t, "0", limitToString(0))
	require.Equal(t, "42", limitToString(42))
}

func TestCommon_IsURL(t *testing.T) {
	require.True(t, IsURL("http://example.com"))
	require.True(t, IsURL("https://example.com"))
	require.True(t, IsURL("HTTP://example.com"))
	require.False(t, IsURL("nats://example.com"))
	require.False(t, IsURL("file:///tmp/x"))
	require.False(t, IsURL("/just/a/path"))
	require.False(t, IsURL(""))
}

func TestCommon_AccountJwtURLFromString(t *testing.T) {
	u, err := AccountJwtURLFromString("https://server.example/jwt/v1", "ACCTPUB")
	require.NoError(t, err)
	require.Equal(t, "https://server.example/jwt/v1/accounts/ACCTPUB", u)

	u, err = AccountJwtURLFromString("https://server.example/", "ACCTPUB")
	require.NoError(t, err)
	require.Equal(t, "https://server.example/accounts/ACCTPUB", u)
}

func TestCommon_OperatorJwtURLFromString(t *testing.T) {
	u, err := OperatorJwtURLFromString("https://server.example/jwt/v1")
	require.NoError(t, err)
	require.Equal(t, "https://server.example/jwt/v1/operator", u)
}

func TestCommon_AccountJwtURL_NoServer(t *testing.T) {
	oc := &jwt.OperatorClaims{}
	oc.Name = "MyOp"
	_, err := AccountJwtURL(oc, &jwt.AccountClaims{})
	require.Error(t, err)
	require.Contains(t, err.Error(), "MyOp")
	require.Contains(t, err.Error(), "account server url")
}

func TestCommon_OperatorJwtURL_NoServer(t *testing.T) {
	oc := &jwt.OperatorClaims{}
	oc.Name = "MyOp"
	_, err := OperatorJwtURL(oc)
	require.Error(t, err)
	require.Contains(t, err.Error(), "MyOp")
}

func TestCommon_ParseMaxResponse(t *testing.T) {
	p := &PermissionsParams{}
	v, err := p.parseMaxResponse("")
	require.NoError(t, err)
	require.Equal(t, 0, v)

	v, err = p.parseMaxResponse("42")
	require.NoError(t, err)
	require.Equal(t, 42, v)

	_, err = p.parseMaxResponse("not-a-number")
	require.Error(t, err)

	require.NoError(t, p.maxResponseValidator(""))
	require.NoError(t, p.maxResponseValidator("7"))
	require.Error(t, p.maxResponseValidator("garbage"))
}

func TestCommon_ValidateAccountNKey(t *testing.T) {
	p := &AddAccountParams{}
	_, _, akp := CreateAccountKey(t)
	aSeed, err := akp.Seed()
	require.NoError(t, err)
	apk, err := akp.PublicKey()
	require.NoError(t, err)

	require.NoError(t, p.validateAccountNKey(string(aSeed)))
	require.NoError(t, p.validateAccountNKey(apk))

	oSeed, _, _ := CreateOperatorKey(t)
	err = p.validateAccountNKey(string(oSeed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a valid account nkey")

	err = p.validateAccountNKey("")
	require.Error(t, err)
}

func Test_NameFlagArgOnlyOnEmpty(t *testing.T) {
	var tests = []struct {
		n   string
		a   []string
		out string
	}{
		{"", nil, ""},
		{"a", nil, "a"},
		{"a", []string{}, "a"},
		{"a", []string{"b", "c"}, "a"},
		{"", []string{"b", "c"}, "b"},
	}

	for i, v := range tests {
		r := nameFlagOrArgument(v.n, v.a)
		require.Equal(t, v.out, r, "failed test %d", i)
	}
}

// userCreds is a creds file for a new user, and the user's seed and public key
func userCreds(t *testing.T) (creds []byte, seed []byte, pub string) {
	t.Helper()
	seed, pub, _ = CreateUserKey(t)
	_, _, akp := CreateAccountKey(t)
	token, err := jwt.NewUserClaims(pub).Encode(akp)
	require.NoError(t, err)
	creds, err = jwt.FormatUserConfig(token, seed)
	require.NoError(t, err)
	return creds, seed, pub
}

func TestExtractJWT(t *testing.T) {
	creds, _, pub := userCreds(t)
	token, err := extractJWT(creds)
	require.NoError(t, err)
	uc, err := jwt.DecodeUserClaims(token)
	require.NoError(t, err)
	require.Equal(t, pub, uc.Subject)

	_, err = extractJWT([]byte("not a jwt"))
	require.ErrorIs(t, err, nkeys.ErrNoBlockFound)
}

func TestExtractSeedOfKind(t *testing.T) {
	creds, _, pub := userCreds(t)
	kp, err := extractSeedOfKind(creds, nkeys.PrefixByteUser)
	require.NoError(t, err)
	got, err := kp.PublicKey()
	require.NoError(t, err)
	require.Equal(t, pub, got)

	aseed, _, _ := CreateAccountKey(t)
	sseed, _, _ := CreateNkey(t, nkeys.PrefixByteServer)
	identities := []nkeys.PrefixByte{nkeys.PrefixByteOperator, nkeys.PrefixByteAccount, nkeys.PrefixByteUser}

	kp, err = extractSeedOfKind(aseed, identities...)
	require.NoError(t, err)
	require.NotNil(t, kp)

	_, err = extractSeedOfKind(aseed, nkeys.PrefixByteUser)
	require.ErrorIs(t, err, nkeys.ErrInvalidNkeySeed)
	require.ErrorContains(t, err, "account")

	_, err = extractSeedOfKind(sseed, identities...)
	require.ErrorIs(t, err, nkeys.ErrInvalidNkeySeed)

	_, err = extractSeedOfKind([]byte("not a seed"), nkeys.PrefixByteUser)
	require.ErrorIs(t, err, nkeys.ErrNoBlockFound)

	// shaped like a seed but not one
	_, err = extractSeedOfKind([]byte("SUAAAAAAAA"), nkeys.PrefixByteUser)
	require.Error(t, err)
}
