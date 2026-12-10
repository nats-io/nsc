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
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	jwtv1 "github.com/nats-io/jwt/v2/v1compat"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"

	"github.com/nats-io/nsc/v2/cmd/store"
)

func Test_AddOperator(t *testing.T) {
	ts := NewEmptyStore(t)

	_, err := os.Lstat(filepath.Join(ts.Dir, "store"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}

	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--name", "O", "--sys", "--generate-signing-key"}...)
	require.NoError(t, err)

	require.FileExists(t, filepath.Join(ts.StoreDir, "O", ".nsc"))
	require.FileExists(t, filepath.Join(ts.StoreDir, "O", "O.jwt"))

	require.FileExists(t, filepath.Join(ts.StoreDir, "O", "accounts", "SYS", "SYS.jwt"))
	require.FileExists(t, filepath.Join(ts.StoreDir, "O", "accounts", "SYS", "users", "sys.jwt"))
}

func TestImportOperator(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, pub, kp := CreateOperatorKey(t)
	oc := jwt.NewOperatorClaims(pub)
	oc.Name = "O"
	token, err := oc.Encode(kp)
	require.NoError(t, err)
	tf := filepath.Join(ts.Dir, "O.jwt")
	require.NoError(t, WriteFile(tf, []byte(token)))

	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf}...)
	require.NoError(t, err)
	storeFile := filepath.Join(ts.StoreDir, "O", ".nsc")
	require.FileExists(t, storeFile)

	check := func() {
		d, err := Read(storeFile)
		require.NoError(t, err)
		var info store.Info
		json.Unmarshal(d, &info)
		require.True(t, info.Managed)
		require.Equal(t, "O", info.Name)

		target := filepath.Join(ts.StoreDir, "O", "O.jwt")
		require.FileExists(t, target)
		d, err = Read(target)
		require.NoError(t, err)
		require.Equal(t, token, string(d))
	}
	check()

	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf}...)
	require.Error(t, err)

	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf, "--force"}...)
	require.NoError(t, err)
	check()

}

func TestAddOperatorInteractive(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteInteractiveCmd(createAddOperatorCmd(), []interface{}{false, "O", "2019-12-01", "2029-12-01", true, true, true})
	require.NoError(t, err)
	d, err := Read(filepath.Join(ts.StoreDir, "O", "O.jwt"))
	require.NoError(t, err)
	oc, err := jwt.DecodeOperatorClaims(string(d))
	require.NoError(t, err)
	require.Equal(t, oc.Name, "O")
	start := time.Unix(oc.NotBefore, 0).UTC()
	require.Equal(t, 2019, start.Year())
	require.Equal(t, time.Month(12), start.Month())
	require.Equal(t, 1, start.Day())
	require.Len(t, oc.SigningKeys, 1)

	expiry := time.Unix(oc.Expires, 0).UTC()
	require.Equal(t, 2029, expiry.Year())
	require.Equal(t, time.Month(12), expiry.Month())
	require.Equal(t, 1, expiry.Day())
	require.NotEmpty(t, oc.SystemAccount)

	sys := filepath.Join(ts.StoreDir, "O", "accounts", "SYS", "SYS.jwt")
	require.FileExists(t, sys)
	sysJWT, err := Read(sys)
	require.NoError(t, err)
	rawSys, err := jwt.DecodeWithKey(string(sysJWT), oc.SigningKeys[0])
	require.NoError(t, err)
	sysClaim := rawSys.(*jwt.AccountClaims)
	require.Equal(t, sysClaim.Issuer, store.CanonicalKeyID(oc.SigningKeys[0]))

	usr := filepath.Join(ts.StoreDir, "O", "accounts", "SYS", "users", "sys.jwt")
	require.FileExists(t, usr)
	usrJWT, err := Read(usr)
	require.NoError(t, err)
	rawUsr, err := jwt.DecodeWithKey(string(usrJWT), sysClaim.SigningKeys.Keys()[0])
	require.NoError(t, err)
	usrClaim := rawUsr.(*jwt.UserClaims)
	_, ok := sysClaim.SigningKeys.GetScope(usrClaim.Issuer)
	require.True(t, ok)
}

func TestImportOperatorInteractive(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, pub, kp := CreateOperatorKey(t)
	oc := jwt.NewOperatorClaims(pub)
	oc.Name = "O"
	token, err := oc.Encode(kp)
	require.NoError(t, err)
	tf := filepath.Join(ts.Dir, "O.jwt")
	require.NoError(t, WriteFile(tf, []byte(token)))

	_, err = ExecuteInteractiveCmd(createAddOperatorCmd(), []interface{}{true, tf})
	require.NoError(t, err)

	target := filepath.Join(ts.StoreDir, "O", "O.jwt")
	require.FileExists(t, target)
}

func Test_ImportOperatorFromURL(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, pub, kp := CreateOperatorKey(t)
	oc := jwt.NewOperatorClaims(pub)
	oc.Name = "O"
	token, err := oc.Encode(kp)
	require.NoError(t, err)

	// create an http server to accept the request
	hts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer r.Body.Close()
		w.WriteHeader(http.StatusOK)
		_, err := w.Write([]byte(token))
		require.NoError(t, err)
	}))
	defer hts.Close()

	u, err := url.Parse(hts.URL)
	require.NoError(t, err)
	u.Path = fmt.Sprintf("/jwt/v1/operators/%s", pub)
	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", u.String()}...)
	require.NoError(t, err)

	ts.SwitchOperator(t, "O")
	oo, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(pub), oo.Subject)
	require.True(t, ts.Store.IsManaged())
}

func Test_AddOperatorWithKey(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	seed, pub, _ := CreateOperatorKey(t)
	cmd := createAddOperatorCmd()
	HoistRootFlags(cmd)
	_, err := ExecuteCmd(cmd, []string{"--name", "T", "-K", string(seed)}...)
	require.NoError(t, err)

	ts.SwitchOperator(t, "T")
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(pub), oc.Subject)
	require.Equal(t, store.CanonicalKeyID(pub), oc.Issuer)
}

func Test_AddOperatorWithKeyInteractive(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	seed, pub, _ := CreateOperatorKey(t)
	cmd := createAddOperatorCmd()
	HoistRootFlags(cmd)

	args := []interface{}{false, "T", "0", "0", false, false, false, string(seed)}
	_, err := ExecuteInteractiveCmd(cmd, args)
	require.NoError(t, err)

	ts.SwitchOperator(t, "T")
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(pub), oc.Subject)
}

func Test_AddWellKnownOperator(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	// create the managed operator store
	_, opk, okp := CreateOperatorKey(t)
	as, _ := RunTestAccountServerWithOperatorKP(t, okp, TasOpts{Vers: 2})
	defer as.Close()

	// add an entry to well known
	ourl, err := url.Parse(as.URL)
	require.NoError(t, err)
	ourl.Path = "/jwt/v1/operator"

	var twko KnownOperator
	twko.AccountServerURL = ourl.String()
	twko.Name = "T"

	ops, _ := GetWellKnownOperators()
	ops = append(ops, twko)
	wellKnownOperators = ops

	// add the well known operator
	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", "T"}...)
	require.NoError(t, err)

	ts.SwitchOperator(t, "T")
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, store.CanonicalKeyID(opk), oc.Subject)
}

func Test_AddNotWellKnownOperator(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	// add the well known operator
	_, err := ExecuteCmd(createAddOperatorCmd(), []string{"--url", "X"}...)
	require.Error(t, err)
}

func Test_AddOperatorNameArg(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	_, err := ExecuteCmd(HoistRootFlags(createAddOperatorCmd()), []string{"X"}...)
	require.NoError(t, err)
	ts.SwitchOperator(t, "X")

	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, "X", oc.Name)
}

func TestImportOperatorV2(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgEd25519)
	require.NoError(t, err)
	pub, err := kp.PublicKey()
	require.NoError(t, err)
	oc := jwtv1.NewOperatorClaims(pub)
	oc.Name = "O"
	token, err := oc.Encode(kp)
	require.NoError(t, err)
	tf := filepath.Join(ts.Dir, "O.jwt")
	require.NoError(t, WriteFile(tf, []byte(token)))

	out, err := ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf}...)
	require.Error(t, err)
	require.Contains(t, out.Err, JWTUpgradeBannerJWT(1).Error())
}

func TestImportReIssuedOperator(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	checkOp := func(pub string) {
		s, err := GetStoreForOperator("O")
		require.NoError(t, err)
		claim, err := s.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, claim.Subject, store.CanonicalKeyID(pub))
	}

	_, pubOld, kpOld := CreateOperatorKey(t)
	oc := jwt.NewOperatorClaims(pubOld)
	oc.Name = "O"
	token, err := oc.Encode(kpOld)
	require.NoError(t, err)
	tf := filepath.Join(ts.Dir, "Oold.jwt")
	require.NoError(t, WriteFile(tf, []byte(token)))
	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf}...)
	require.NoError(t, err)
	checkOp(pubOld)

	// simulate reissuing operator
	_, pubNew, kpNew := CreateOperatorKey(t)
	oc = jwt.NewOperatorClaims(pubNew)
	oc.Name = "O"
	token, err = oc.Encode(kpNew)
	require.NoError(t, err)
	tf = filepath.Join(ts.Dir, "Onew.jwt")
	require.NoError(t, WriteFile(tf, []byte(token)))
	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf, "--force"}...)
	require.NoError(t, err)
	checkOp(pubNew)
}

func Test_AddOperatorBadName(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), []string{"A/B"}...)
	require.Error(t, err)
	require.Contains(t, err.Error(), "name cannot contain '/' or '\\'")

	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"foo\\bar"}...)
	require.Error(t, err)
	require.Contains(t, err.Error(), "name cannot contain '/' or '\\'")
}

func Test_AddOperator_MissingName(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd())
	require.Error(t, err)
	require.Contains(t, err.Error(), "operator name is required")
}

func Test_AddOperator_ForceWithoutURL(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// --force only valid alongside --url import
	_, err := ExecuteCmd(createAddOperatorCmd(), []string{"--name", "O", "--force"}...)
	require.Error(t, err)
	require.Contains(t, err.Error(), "force only works with -u")
}

func Test_AddOperator_TokenWithSysAccount(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// build a token to import
	_, pub, kp := CreateOperatorKey(t)
	oc := jwt.NewOperatorClaims(pub)
	oc.Name = "O"
	token, err := oc.Encode(kp)
	require.NoError(t, err)
	tf := filepath.Join(ts.Dir, "O.jwt")
	require.NoError(t, WriteFile(tf, []byte(token)))

	_, err = ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf, "--sys"}...)
	require.Error(t, err)
	require.Contains(t, err.Error(), "importing an operator is not compatible with system account generation")
}

func Test_AddOperator_DuplicateWithoutForce(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// create operator O
	_, err := ExecuteCmd(createAddOperatorCmd(), []string{"--name", "O"}...)
	require.NoError(t, err)

	// import a token to replace it without --force fails
	_, pub, kp := CreateOperatorKey(t)
	oc := jwt.NewOperatorClaims(pub)
	oc.Name = "O"
	token, err := oc.Encode(kp)
	require.NoError(t, err)
	tf := filepath.Join(ts.Dir, "Oimport.jwt")
	require.NoError(t, WriteFile(tf, []byte(token)))

	out, err := ExecuteCmd(createAddOperatorCmd(), []string{"--url", tf}...)
	require.Error(t, err)
	// "exists already" surfaces in the report details on stderr;
	// top-level err is the summary "all jobs failed"
	require.Contains(t, out.Err, "exists already")
}
