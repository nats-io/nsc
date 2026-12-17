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
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

var fingerprintRE = regexp.MustCompile(`fingerprint: ([0-9a-f]{64})`)

// csrFingerprint returns the fingerprint a csr command printed.
func csrFingerprint(t *testing.T, out CmdOutput) string {
	t.Helper()
	m := fingerprintRE.FindStringSubmatch(out.Out + out.Err)
	require.NotNil(t, m, out.Out+out.Err)
	return m[1]
}

// writeAccountJWT writes the stored account JWT of name to a file in dir.
func writeAccountJWT(t *testing.T, ts *TestStore, name string) string {
	t.Helper()
	raw, err := ts.Store.ReadRawAccountClaim(name)
	require.NoError(t, err)
	fp := filepath.Join(ts.Dir, name+".jwt")
	require.NoError(t, os.WriteFile(fp, raw, 0600))
	return fp
}

// startOperatorServer runs nats-server for the operator store with the system
// account and accounts preloaded, and returns its urls.
func startOperatorServer(t *testing.T, ts *TestStore, accounts ...string) string {
	t.Helper()
	op, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	opRaw, err := ts.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	dir := filepath.Join(ts.Dir, "srv")
	require.NoError(t, os.MkdirAll(dir, 0700))
	opFile := filepath.Join(dir, "op.jwt")
	require.NoError(t, os.WriteFile(opFile, opRaw, 0600))
	conf := "listen: 127.0.0.1:-1\n" +
		"operator: '" + filepath.ToSlash(opFile) + "'\n" +
		"system_account: " + op.SystemAccount + "\n" +
		"resolver: MEMORY\n" +
		"resolver_preload: {\n"
	for _, n := range append([]string{"SYS"}, accounts...) {
		ac, err := ts.Store.ReadAccountClaim(n)
		require.NoError(t, err)
		raw, err := ts.Store.ReadRawAccountClaim(n)
		require.NoError(t, err)
		conf += "  " + ac.Subject + ": " + strings.TrimSpace(string(raw)) + "\n"
	}
	conf += "}\n"
	confFile := filepath.Join(dir, "nats.conf")
	require.NoError(t, os.WriteFile(confFile, []byte(conf), 0600))
	// a stopped server leaves its ports file, which a new one would find
	ts.StopServer()
	old, _ := filepath.Glob(filepath.Join(ts.Dir, "nats-server", "*.ports"))
	for _, f := range old {
		require.NoError(t, os.Remove(f))
	}
	ports := ts.RunServerWithConfig(t, confFile)
	return strings.Join(ports.Nats, ",")
}

func requireConnects(t *testing.T, url, creds string) {
	t.Helper()
	nc, err := nats.Connect(url, userCredentialsOption(creds))
	require.NoError(t, err)
	require.NoError(t, nc.Flush())
	nc.Close()
}

// The owner of an account has a managed store and the account keys; the
// operator has its own store and keys. The owner asks for an identity change,
// the operator checks and applies it.
func Test_CsrIDChangeEndToEnd(t *testing.T) {
	tsOp := NewEmptyStore(t)
	defer tsOp.Done(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--alg", "mldsa44", "--sys")
	require.NoError(t, err)
	reloadTestStore(t, tsOp, "OP")

	// A: a classical account with a user its identity signed
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u")
	require.NoError(t, err)
	// S: a classical account under strict signing key usage
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "S", "--alg", "ed25519")
	require.NoError(t, err)
	sSK := addSigningKey(t, tsOp, "S")
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "S", "--name", "su", "-K", sSK)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "S", "--require-signing-keys")
	require.NoError(t, err)
	// N: an account whose owner lost the identity key
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "N", "--alg", "ed25519")
	require.NoError(t, err)

	opRaw, err := tsOp.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	opFile := filepath.Join(tsOp.Dir, "OP.jwt")
	require.NoError(t, os.WriteFile(opFile, opRaw, 0600))

	orig := map[string]*jwt.AccountClaims{}
	files := map[string]string{}
	keys := map[string]nkeys.KeyPair{}
	for _, n := range []string{"A", "S", "N"} {
		orig[n], err = tsOp.Store.ReadAccountClaim(n)
		require.NoError(t, err)
		files[n] = writeAccountJWT(t, tsOp, n)
		keys[n], err = tsOp.KeyStore.GetKeyPair(orig[n].PrincipalID())
		require.NoError(t, err)
		// the operator does not hold the keys of the accounts
		require.NoError(t, tsOp.KeyStore.Remove(orig[n].PrincipalID()))
	}
	uCreds := tsOp.KeyStore.CalcUserCredsPath("A", "u")
	suCreds := tsOp.KeyStore.CalcUserCredsPath("S", "su")

	// the owner's managed store
	tsOwner := NewEmptyStore(t)
	defer tsOwner.Done(t)
	_, err = ExecuteCmd(createAddOperatorCmd(), "--url", opFile)
	require.NoError(t, err)
	reloadTestStore(t, tsOwner, "OP")
	require.True(t, tsOwner.Store.IsManaged())
	for _, n := range []string{"A", "S", "N"} {
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", files[n])
		require.NoError(t, err)
	}
	for _, n := range []string{"A", "S"} {
		_, err = tsOwner.KeyStore.Store(keys[n])
		require.NoError(t, err)
	}

	create := func(args ...string) (CmdOutput, error) {
		return ExecuteCmd(createCsrCreateIDChangeRequestCmd(), args...)
	}
	process := func(args ...string) (CmdOutput, error) {
		return ExecuteCmd(HoistRootFlags(createCsrProcessIDChangeRequestCmd()), args...)
	}

	// the owner creates requests
	aReq := filepath.Join(tsOwner.Dir, "A-change.jwt")
	_, err = create("-a", "A")
	require.ErrorContains(t, err, "--output-file is required")
	_, err = create("-a", "A", "--alg", "ed25519", "-o", aReq)
	require.ErrorContains(t, err, "post-quantum")
	_, err = create("-a", "A", "--expires", "0s", "-o", aReq)
	require.ErrorContains(t, err, "--expires must be positive")
	_, err = create("-a", "N", "-o", aReq)
	require.ErrorContains(t, err, "is not in the keystore")
	_, err = create("-a", "A", "--force", "-o", aReq)
	require.ErrorContains(t, err, "unknown flag")
	require.NoFileExists(t, aReq)

	out, err := create("-a", "A", "-o", aReq)
	require.NoError(t, err, out.Out+out.Err)
	aRaw, err := os.ReadFile(aReq)
	require.NoError(t, err)
	aFP := csrFingerprint(t, out)
	require.Equal(t, jwtFingerprint(string(aRaw)), aFP)
	accountID, from, aNewID := peekIDChangeRequest(string(aRaw))
	require.Equal(t, orig["A"].Subject, accountID)
	require.Equal(t, orig["A"].Subject, from)
	require.Contains(t, out.Out+out.Err, "from: "+from)
	require.Contains(t, out.Out+out.Err, "to:   "+aNewID)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(aNewID))
	require.True(t, tsOwner.KeyStore.HasPrivateKey(aNewID))
	// the stored account does not change
	local, err := tsOwner.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, orig["A"].PrincipalID(), local.PrincipalID())

	// describe jwt prints the same fingerprint
	out, err = ExecuteCmd(createDescribeJwtCmd(), "-f", aReq, "--fingerprint")
	require.NoError(t, err)
	require.Equal(t, aFP, strings.TrimSpace(out.Out))

	sReq := filepath.Join(tsOwner.Dir, "S-change.jwt")
	out, err = create("-a", "S", "--alg", "mldsa65", "--expires", "30m", "-o", sReq)
	require.NoError(t, err, out.Out+out.Err)
	sRaw, err := os.ReadFile(sReq)
	require.NoError(t, err)
	_, _, sNewID := peekIDChangeRequest(string(sRaw))
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(sNewID))

	// a managed store does not process requests
	_, err = process("--in", aReq)
	require.ErrorContains(t, err, "managed")

	// the operator processes them
	useTestStore(t, tsOp, "OP")
	_, err = process()
	require.ErrorContains(t, err, "--in is required")
	out, err = process("--in", aReq, "--fingerprint", strings.Repeat("0", 64))
	require.ErrorContains(t, err, "does not match the fingerprint")
	// the fingerprint and the change are printed even when the request is refused
	require.Contains(t, out.Out+out.Err, "fingerprint: "+aFP)
	require.Contains(t, out.Out+out.Err, "to:   "+aNewID)
	_, err = process("--in", aReq, "--max-age", "30m")
	require.ErrorContains(t, err, "longer than the maximum age")
	_, err = process("--in", aReq, "--max-age", "0s")
	require.ErrorContains(t, err, "--max-age must be positive")
	_, err = process("--in", aReq, "--clock-skew", "-1s")
	require.ErrorContains(t, err, "--clock-skew must not be negative")
	out, err = process("--in", files["A"])
	require.ErrorContains(t, err, "not an account id change request")
	require.Contains(t, out.Out+out.Err, "fingerprint: ")
	stillOld, err := tsOp.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, orig["A"].PrincipalID(), stillOld.PrincipalID())

	out, err = process("--in", aReq, "--fingerprint", aFP)
	require.NoError(t, err, out.Out+out.Err)
	require.Contains(t, out.Out+out.Err, "fingerprint: "+aFP)
	require.Contains(t, out.Out+out.Err, "the fingerprint matches")
	gotA, err := tsOp.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, orig["A"].Subject, gotA.Subject)
	require.Equal(t, aNewID, gotA.PrincipalID())
	require.True(t, nkeys.IsValidOperatorID(gotA.Issuer))
	require.True(t, nkeys.Algorithm(gotA.Issuer).IsPostQuantum())
	require.False(t, tsOp.KeyStore.HasPrivateKey(aNewID))
	// the old identity stays as an unscoped signing key, and a new one is added
	scope, ok := gotA.SigningKeys.GetScope(orig["A"].Subject)
	require.True(t, ok)
	require.Nil(t, scope)
	require.Len(t, gotA.SigningKeys, 2)
	var aSK string
	for k := range gotA.SigningKeys {
		if k != orig["A"].Subject {
			aSK = k
		}
	}
	require.True(t, nkeys.Algorithm(aSK).IsPostQuantum())
	// nothing else changes
	require.Equal(t, orig["A"].Limits, gotA.Limits)
	require.Equal(t, orig["A"].Name, gotA.Name)

	// the request does not apply twice
	_, err = process("--in", aReq)
	require.ErrorContains(t, err, "not by the current identity")

	out, err = process("--in", sReq)
	require.NoError(t, err, out.Out+out.Err)
	require.Contains(t, out.Out+out.Err, "strict signing key usage is on")
	gotS, err := tsOp.Store.ReadAccountClaim("S")
	require.NoError(t, err)
	require.Equal(t, orig["S"].Subject, gotS.Subject)
	require.Equal(t, sNewID, gotS.PrincipalID())
	require.False(t, gotS.SigningKeys.Contains(orig["S"].Subject))
	require.True(t, gotS.SigningKeys.Contains(sSK))
	require.Len(t, gotS.SigningKeys, 2)
	require.True(t, gotS.StrictSigningKeyUsage)

	out, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err, out.Out+out.Err)

	// the user that the old identity signed still connects
	url := startOperatorServer(t, tsOp, "A", "S")
	defer tsOp.StopServer()
	requireConnects(t, url, uCreds)
	requireConnects(t, url, suCreds)

	// the owner brings the store up to date (install-id-change-request is not
	// implemented yet) and signs a user with the new signing key
	aFile := writeAccountJWT(t, tsOp, "A")
	useTestStore(t, tsOwner, "OP")
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", aFile, "--overwrite")
	require.NoError(t, err)
	require.True(t, tsOwner.KeyStore.HasPrivateKey(aSK))
	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), "--account", "A", "--name", "u2", "-K", aSK)
	require.NoError(t, err)
	// the keystore path follows the active store: keep the path
	u2Creds := tsOwner.KeyStore.CalcUserCredsPath("A", "u2")
	requireConnects(t, url, u2Creds)

	// a second change, from one post-quantum identity to another
	aReq2 := filepath.Join(tsOwner.Dir, "A-change-2.jwt")
	out, err = create("-a", "A", "-o", aReq2)
	require.NoError(t, err, out.Out+out.Err)
	a2Raw, err := os.ReadFile(aReq2)
	require.NoError(t, err)
	_, from2, aNewID2 := peekIDChangeRequest(string(a2Raw))
	require.Equal(t, aNewID, from2)
	require.NotEqual(t, orig["A"].Subject, from2)

	useTestStore(t, tsOp, "OP")
	out, err = process("--in", aReq2)
	require.NoError(t, err, out.Out+out.Err)
	gotA2, err := tsOp.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, orig["A"].Subject, gotA2.Subject)
	require.Equal(t, aNewID2, gotA2.PrincipalID())
	require.True(t, gotA2.SigningKeys.Contains(aNewID))
	require.True(t, gotA2.SigningKeys.Contains(orig["A"].Subject))
	require.True(t, gotA2.SigningKeys.Contains(aSK))
	require.Len(t, gotA2.SigningKeys, 4)

	// users signed by every earlier key still connect
	url = startOperatorServer(t, tsOp, "A", "S")
	requireConnects(t, url, uCreds)
	requireConnects(t, url, u2Creds)
}

// The operator must be post-quantum for both sides.
func Test_CsrIDChangeRequiresPQOperator(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "ed25519")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.NoError(t, err)
	_, err = ExecuteCmd(createCsrCreateIDChangeRequestCmd(), "-a", "A", "-o", filepath.Join(ts.Dir, "r.jwt"))
	require.ErrorContains(t, err, "is not post-quantum")

	// a request made for a post-quantum operator is refused too
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	cur, err := ts.KeyStore.GetKeyPair(ac.Subject)
	require.NoError(t, err)
	newKP, err := nkeys.CreatePair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	sk, err := nkeys.CreatePair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	op, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	nbf := op.IssuedAt
	tok, err := encodeIDChangeRequest(ac.Subject, op.Subject, nbf, nbf+3600, cur, newKP, sk)
	require.NoError(t, err)
	fp := filepath.Join(ts.Dir, "r.jwt")
	require.NoError(t, os.WriteFile(fp, []byte(tok), 0600))
	_, err = ExecuteCmd(createCsrProcessIDChangeRequestCmd(), "--in", fp)
	require.ErrorContains(t, err, "requires a post-quantum operator")
}

func Test_DescribeJwtFingerprint(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	ts.AddAccount(t, "A")
	raw, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	fp := filepath.Join(ts.Dir, "A.jwt")
	require.NoError(t, os.WriteFile(fp, append([]byte("\n"), append(raw, '\n', '\n')...), 0600))
	out, err := ExecuteCmd(createDescribeJwtCmd(), "-f", fp, "--fingerprint")
	require.NoError(t, err)
	require.Equal(t, jwtFingerprint(string(raw))+"\n", out.Out)
}

// The owner may give the current identity key with -K, and the new keys with
// --new-key and --new-signing-key, instead of the keystore. Given keys are
// never stored.
func Test_CsrCreateIDChangeKeyFlags(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "OP")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.NoError(t, err)
	// a post-quantum signing key, which passes every check but being listed
	pqSK, err := nkeys.CreatePair(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	pqSKPub, err := pqSK.PublicKey()
	require.NoError(t, err)
	existingSK, err := pqSK.ID()
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(pqSK)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", pqSKPub)
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "B", "--alg", "mldsa44")
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	bc, err := ts.Store.ReadAccountClaim("B")
	require.NoError(t, err)
	keyDir := filepath.Join(ts.Dir, "given")
	require.NoError(t, os.MkdirAll(keyDir, 0700))
	seedFile := func(kp nkeys.KeyPair) string { return StoreKey(t, kp, keyDir) }
	seedOf := func(kp nkeys.KeyPair) string {
		s, err := kp.Seed()
		require.NoError(t, err)
		return string(s)
	}
	stored := func(id string) nkeys.KeyPair {
		kp, err := ts.KeyStore.GetKeyPair(id)
		require.NoError(t, err)
		require.NotNil(t, kp)
		return kp
	}
	newKey := func(prefix nkeys.PrefixByte, alg nkeys.Alg) (nkeys.KeyPair, string) {
		kp, err := nkeys.CreatePair(prefix, alg)
		require.NoError(t, err)
		id, err := kp.ID()
		require.NoError(t, err)
		return kp, id
	}
	aCurrent := stored(ac.PrincipalID())
	bCurrent := stored(bc.PrincipalID())
	skKP := stored(existingSK)

	out := filepath.Join(ts.Dir, "r.jwt")
	create := func(args ...string) (CmdOutput, error) {
		return ExecuteCmd(HoistRootFlags(createCsrCreateIDChangeRequestCmd()), append(args, "-o", out)...)
	}

	// the current identity from -K, while the keystore lacks it
	require.NoError(t, ts.KeyStore.Remove(ac.PrincipalID()))
	_, err = create("-a", "A")
	require.ErrorContains(t, err, "pass it with -K")
	_, err = create("-a", "A", "-K", ac.PrincipalID())
	require.ErrorContains(t, err, "invalid -K")
	o, err := create("-a", "A", "-K", seedFile(aCurrent))
	require.NoError(t, err, o.Out+o.Err)
	require.Contains(t, o.Out+o.Err, "from -K, not stored")
	require.False(t, ts.KeyStore.HasPrivateKey(ac.PrincipalID()))
	o, err = create("-a", "A", "-K", seedOf(aCurrent))
	require.NoError(t, err, o.Out+o.Err)
	require.False(t, ts.KeyStore.HasPrivateKey(ac.PrincipalID()))
	// a public key names the seed in the keystore
	_, err = ts.KeyStore.Store(aCurrent)
	require.NoError(t, err)
	o, err = create("-a", "A", "-K", ac.PrincipalID())
	require.NoError(t, err, o.Out+o.Err)
	// a key that is not the current identity
	_, err = create("-a", "A", "-K", seedFile(bCurrent))
	require.ErrorContains(t, err, "is not the current identity key")
	_, err = create("-a", "A", "-K", seedFile(skKP))
	require.ErrorContains(t, err, "is not the current identity key")

	// given new keys are used and not stored
	givenID, idID := newKey(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	givenSK, skID := newKey(nkeys.PrefixByteAccount, nkeys.AlgMLDSA87)
	o, err = create("-a", "A", "--new-key", seedFile(givenID), "--new-signing-key", seedOf(givenSK))
	require.NoError(t, err, o.Out+o.Err)
	require.Contains(t, o.Out+o.Err, "using the given new identity key \""+idID+"\"")
	require.Contains(t, o.Out+o.Err, "using the given new signing key \""+skID+"\"")
	require.Contains(t, o.Out+o.Err, "nsc import keys --dir")
	require.False(t, ts.KeyStore.HasPrivateKey(idID))
	require.False(t, ts.KeyStore.HasPrivateKey(skID))
	raw, err := os.ReadFile(out)
	require.NoError(t, err)
	tok := string(raw)
	_, _, to := peekIDChangeRequest(tok)
	require.Equal(t, idID, to)

	// the operator (this store) accepts it, and the account gets the given keys
	o, err = ExecuteCmd(createCsrProcessIDChangeRequestCmd(), "--in", out)
	require.NoError(t, err, o.Out+o.Err)
	got, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, idID, got.PrincipalID())
	require.True(t, got.SigningKeys.Contains(skID))
	ac = got

	// a request for an account the operator doesn't have
	op, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	strayKP, _ := newKey(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	strayPub, err := strayKP.PublicKey()
	require.NoError(t, err)
	strayNew, _ := newKey(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	straySK, _ := newKey(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	nbf := time.Now().Unix()
	strayTok, err := encodeIDChangeRequest(strayPub, op.Subject, nbf, nbf+3600, strayKP, strayNew, straySK)
	require.NoError(t, err)
	strayFile := filepath.Join(ts.Dir, "stray.jwt")
	require.NoError(t, os.WriteFile(strayFile, []byte(strayTok), 0600))
	o, err = ExecuteCmd(createCsrProcessIDChangeRequestCmd(), "--in", strayFile)
	require.ErrorContains(t, err, "is not in the operator's store")
	require.Contains(t, o.Out+o.Err, "fingerprint: "+jwtFingerprint(strayTok))

	// only one key given: the other is generated and stored
	givenID2, idID2 := newKey(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	o, err = create("-a", "A", "-K", seedFile(givenID), "--new-key", seedFile(givenID2))
	require.NoError(t, err, o.Out+o.Err)
	require.Contains(t, o.Out+o.Err, "using the given new identity key")
	require.Contains(t, o.Out+o.Err, "generated and stored new signing key")
	require.False(t, ts.KeyStore.HasPrivateKey(idID2))

	// keys that are refused
	edKP, _ := newKey(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	userKP, _ := newKey(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	otherKP, otherID := newKey(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	otherPub, err := otherKP.PublicKey()
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(otherKP)
	require.NoError(t, err)
	aK := seedFile(givenID)
	for _, c := range []struct {
		name string
		args []string
		err  string
	}{
		{"public key for --new-key", []string{"--new-key", otherPub}, "not a public key"},
		{"id for --new-key", []string{"--new-key", otherID}, "not a public key"},
		{"public key for --new-signing-key", []string{"--new-signing-key", otherPub}, "not a public key"},
		{"classical --new-key", []string{"--new-key", seedOf(edKP)}, "must be a post-quantum key"},
		{"classical --new-signing-key", []string{"--new-signing-key", seedFile(edKP)}, "must be a post-quantum key"},
		{"user --new-key", []string{"--new-key", seedOf(userKP)}, "not a valid account key"},
		{"user --new-signing-key", []string{"--new-signing-key", seedFile(userKP)}, "not a valid account key"},
		{"not a key", []string{"--new-key", "nonsense"}, "invalid --new-key"},
		{"same new keys", []string{"--new-key", seedOf(otherKP), "--new-signing-key", seedFile(otherKP)}, "the new signing key is the new identity"},
		{"new identity is the current identity", []string{"--new-key", aK}, "the new identity is the current identity"},
		{"new signing key is the current identity", []string{"--new-signing-key", aK}, "the new signing key is the current identity"},
		{"new identity is a signing key", []string{"--new-key", seedOf(skKP)}, "is already a signing key"},
		{"new signing key is a signing key", []string{"--new-signing-key", seedFile(skKP)}, "is already a signing key"},
		{"new signing key is the one added last", []string{"--new-signing-key", seedOf(givenSK)}, "is already a signing key"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, err := create(append([]string{"-a", "A", "-K", aK}, c.args...)...)
			require.ErrorContains(t, err, c.err)
		})
	}
	// the refused keys are not stored
	require.False(t, ts.KeyStore.HasPrivateKey(idID2))
	require.True(t, ac.SigningKeys.Contains(existingSK))
}
