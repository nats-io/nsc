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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/internal/fips"
	"github.com/stretchr/testify/require"
)

func Test_PQValidateFileAndStoreFallbacks(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP")
	require.NoError(t, err)
	ts.SwitchOperator(t, "OP")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A1")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A2")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A1", "--name", "U1")
	require.NoError(t, err)

	// Read raw tokens
	opRaw, err := ts.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	a1Raw, err := ts.Store.ReadRawAccountClaim("A1")
	require.NoError(t, err)
	a2Raw, err := ts.Store.ReadRawAccountClaim("A2")
	require.NoError(t, err)
	u1Raw, err := ts.Store.ReadRawUserClaim("A1", "U1")
	require.NoError(t, err)

	// Create an expired account claim under the same operator to trigger validation issues
	// and multi-account summary aggregation in validateFile.
	opKP, err := ts.KeyStore.GetKeyPair(ts.GetOperatorPublicKey(t))
	require.NoError(t, err)
	expKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	expID, err := expKP.ID()
	require.NoError(t, err)
	expPub, err := expKP.PublicKey()
	require.NoError(t, err)
	expAC := jwt.NewAccountClaims(expID)
	expAC.Name = "EXP"
	expAC.PublicKey = expPub
	expAC.Expires = time.Now().Add(-time.Hour).Unix()
	expTok, err := expAC.Encode(opKP)
	require.NoError(t, err)

	// Write a packed-style file with blank lines, user BEFORE account (tests pre-collect),
	// operator, two accounts, and expired account.
	tmp := t.TempDir()
	packedPath := filepath.Join(tmp, "packed.jwt")
	content := strings.Join([]string{
		"",
		"user/U1|" + strings.TrimSpace(string(u1Raw)),
		"op/OP|" + strings.TrimSpace(string(opRaw)),
		"acc/A1|" + strings.TrimSpace(string(a1Raw)),
		"acc/A2|" + strings.TrimSpace(string(a2Raw)),
		"acc/EXP|" + expTok,
		"",
	}, "\n")
	require.NoError(t, os.WriteFile(packedPath, []byte(content), 0600))

	// validateFile reports errors because EXP is expired, exercising summary aggregation too.
	out, err := ExecuteCmd(createValidateCommand(), "--file", packedPath)
	require.Error(t, err)
	require.Contains(t, out.Out, "summary of all accounts")

	// Valid-only packed file without operator line relies on store.ResolveIssuerKey fallback.
	validPath := filepath.Join(tmp, "valid.jwt")
	validContent := strings.Join([]string{
		strings.TrimSpace(string(u1Raw)),
		strings.TrimSpace(string(a1Raw)),
		strings.TrimSpace(string(a2Raw)),
	}, "\n")
	require.NoError(t, os.WriteFile(validPath, []byte(validContent), 0600))
	_, err = ExecuteCmd(createValidateCommand(), "--file", validPath)
	require.NoError(t, err)

	// Missing file error
	_, err = ExecuteCmd(createValidateCommand(), "--file", filepath.Join(tmp, "does-not-exist.jwt"))
	require.Error(t, err)

	// Unverifiable foreign PQ token error
	foreignOp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	foreignAcc, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	fID, _ := foreignAcc.ID()
	fPub, _ := foreignAcc.PublicKey()
	fac := jwt.NewAccountClaims(fID)
	fac.Name = "FOREIGN"
	fac.PublicKey = fPub
	fTok, err := fac.Encode(foreignOp)
	require.NoError(t, err)

	badPath := filepath.Join(tmp, "foreign.jwt")
	require.NoError(t, os.WriteFile(badPath, []byte(fTok+"\n"), 0600))
	_, err = ExecuteCmd(createValidateCommand(), "--file", badPath)
	require.Error(t, err)

	// Corrupt JWT token error
	corruptPath := filepath.Join(tmp, "corrupt.jwt")
	require.NoError(t, os.WriteFile(corruptPath, []byte("not-a-jwt\n"), 0600))
	_, err = ExecuteCmd(createValidateCommand(), "--file", corruptPath)
	require.Error(t, err)
}

func Test_PQConfigBuildersOutOfOrderAndServerConfig(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--sys")
	require.NoError(t, err)
	ts.SwitchOperator(t, "OP")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "APP")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "APP", "--name", "USR")
	require.NoError(t, err)

	opRaw, err := ts.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	sysRaw, err := ts.Store.ReadRawAccountClaim("SYS")
	require.NoError(t, err)
	appRaw, err := ts.Store.ReadRawAccountClaim("APP")
	require.NoError(t, err)
	usrRaw, err := ts.Store.ReadRawUserClaim("APP", "USR")
	require.NoError(t, err)
	sysAC, err := ts.Store.ReadAccountClaim("SYS")
	require.NoError(t, err)

	// Foreign PQ account for negative verification checks
	fOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	fAcc, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	fAccID, _ := fAcc.ID()
	fAccPub, _ := fAcc.PublicKey()
	fac := jwt.NewAccountClaims(fAccID)
	fac.Name = "FOREIGN"
	fac.PublicKey = fAccPub
	foreignAccTok, err := fac.Encode(fOp)
	require.NoError(t, err)
	fUsr, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	fUsrID, _ := fUsr.ID()
	fUsrPub, _ := fUsr.PublicKey()
	fuc := jwt.NewUserClaims(fUsrID)
	fuc.Name = "FUSR"
	fuc.PublicKey = fUsrPub
	foreignUsrTok, err := fuc.Encode(fAcc)
	require.NoError(t, err)

	t.Run("NKeyConfigBuilder out-of-order pending flush and errors", func(t *testing.T) {
		cb := NewNKeyConfigBuilder()
		// Add account & user BEFORE operator -> queued as pending
		require.NoError(t, cb.Add(appRaw))
		require.NoError(t, cb.Add(usrRaw))
		// Now add operator -> flushes pending accounts & users
		require.NoError(t, cb.Add(opRaw))
		out, err := cb.Generate()
		require.NoError(t, err)
		require.Contains(t, string(out), "APP")

		// Error cases
		require.Error(t, cb.Add([]byte("garbage")))
		require.Error(t, cb.Add([]byte(foreignAccTok)))
		require.Error(t, cb.Add([]byte(foreignUsrTok)))

		// Pending account fails when mismatched operator arrives
		cb2 := NewNKeyConfigBuilder()
		require.NoError(t, cb2.Add([]byte(foreignAccTok)))
		require.Error(t, cb2.Add(opRaw))

		// Pending user fails when mismatched account/operator arrives
		cb3 := NewNKeyConfigBuilder()
		require.NoError(t, cb3.Add(appRaw))
		require.NoError(t, cb3.Add([]byte(foreignUsrTok)))
		require.Error(t, cb3.Add(opRaw))
	})

	t.Run("NatsResolverConfigBuilder out-of-order and cache mode", func(t *testing.T) {
		cb := NewNatsResolverConfigBuilder(true)
		require.Error(t, cb.SetOutputDir(t.TempDir()))
		_, err := cb.Generate()
		require.Error(t, err) // operator not set

		require.NoError(t, cb.SetSystemAccount(sysAC.Subject))
		// Add sys account BEFORE operator -> pendingSysToken
		require.NoError(t, cb.Add(sysRaw))
		// Add operator
		require.NoError(t, cb.Add(opRaw))
		out, err := cb.Generate()
		require.NoError(t, err)
		require.Contains(t, string(out), "type: cache")
		require.Contains(t, string(out), sysAC.Subject)

		// Missing system account error
		cbNoSys := NewNatsResolverConfigBuilder(false)
		require.NoError(t, cbNoSys.Add(opRaw))
		_, err = cbNoSys.Generate()
		require.Error(t, err)

		// Foreign pending system account rejected on Generate
		cbBad := NewNatsResolverConfigBuilder(false)
		require.NoError(t, cbBad.SetSystemAccount(fAccID))
		require.NoError(t, cbBad.Add([]byte(foreignAccTok)))
		require.NoError(t, cbBad.Add(opRaw))
		_, err = cbBad.Generate()
		require.Error(t, err)

		// Foreign account after operator rejected immediately
		cbBad2 := NewNatsResolverConfigBuilder(false)
		require.NoError(t, cbBad2.Add(opRaw))
		require.Error(t, cbBad2.Add([]byte(foreignAccTok)))
	})

	t.Run("MemResolverConfigBuilder out-of-order pending flush and errors", func(t *testing.T) {
		cb := NewMemResolverConfigBuilder()
		_, err := cb.Generate()
		require.Error(t, err) // operator not set

		// Add account BEFORE operator -> pendingAccounts
		require.NoError(t, cb.Add(appRaw))
		require.NoError(t, cb.Add(opRaw))
		out, err := cb.Generate()
		require.NoError(t, err)
		require.Contains(t, string(out), "APP")

		// Foreign pending account fails verifyPending on Generate
		cbBad := NewMemResolverConfigBuilder()
		require.NoError(t, cbBad.Add([]byte(foreignAccTok)))
		require.NoError(t, cbBad.Add(opRaw))
		_, err = cbBad.Generate()
		require.Error(t, err)

		// Foreign account after operator rejected immediately
		cbBad2 := NewMemResolverConfigBuilder()
		require.NoError(t, cbBad2.Add(opRaw))
		require.Error(t, cbBad2.Add([]byte(foreignAccTok)))
	})

	t.Run("nsc generate config modes and force overwrite", func(t *testing.T) {
		tmp := t.TempDir()
		cfgFile := filepath.Join(tmp, "server.conf")
		_, err := ExecuteCmd(createServerConfigCmd(), "--mem-resolver", "--config-file", cfgFile)
		require.NoError(t, err)
		// Existing file without --force fails
		_, err = ExecuteCmd(createServerConfigCmd(), "--mem-resolver", "--config-file", cfgFile)
		require.Error(t, err)
		// With --force succeeds
		_, err = ExecuteCmd(createServerConfigCmd(), "--mem-resolver", "--config-file", cfgFile, "--force")
		require.NoError(t, err)

		// Dir mode existing + force + non-dir error
		outDir := filepath.Join(tmp, "out")
		require.NoError(t, os.MkdirAll(outDir, 0700))
		_, err = ExecuteCmd(createServerConfigCmd(), "--mem-resolver", "--dir", outDir)
		require.Error(t, err)
		_, err = ExecuteCmd(createServerConfigCmd(), "--mem-resolver", "--dir", outDir, "--force")
		require.NoError(t, err)
		_, err = ExecuteCmd(createServerConfigCmd(), "--mem-resolver", "--dir", cfgFile, "--force")
		require.Error(t, err)

		// --nats-resolver, --nats-resolver-cache, and --nkey modes
		_, err = ExecuteCmd(createServerConfigCmd(), "--nats-resolver", "--sys-account", "SYS")
		require.NoError(t, err)
		_, err = ExecuteCmd(createServerConfigCmd(), "--nats-resolver-cache", "--sys-account", sysAC.Subject)
		require.NoError(t, err)
		// --nkey fails on operator with system account set
		_, err = ExecuteCmd(createServerConfigCmd(), "--nkey")
		require.Error(t, err)

		// --nkey succeeds on an operator without a system account
		_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "OP_NOSYS")
		require.NoError(t, err)
		ts.SwitchOperator(t, "OP_NOSYS")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A1")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A1", "--name", "U1")
		require.NoError(t, err)
		_, err = ExecuteCmd(createServerConfigCmd(), "--nkey")
		require.NoError(t, err)
	})
}

func Test_PQReissueAccountAndOperatorBranches(t *testing.T) {
	t.Run("reissue account edge cases and flags", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--sys")
		require.NoError(t, err)
		ts.SwitchOperator(t, "OP")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A1", "--alg", "ed25519")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A2")
		require.NoError(t, err)

		a1Claim, err := ts.Store.ReadAccountClaim("A1")
		require.NoError(t, err)
		a2Claim, err := ts.Store.ReadAccountClaim("A2")
		require.NoError(t, err)
		opClaim, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)

		// Invalid --expires / past --expires / invalid --auth-expires / past --auth-expires
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--expires", "not-a-date")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--expires", "2020-01-01")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--auth-expires", "not-a-date")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--auth-expires", "2020-01-01")
		require.Error(t, err)

		// Invalid --audience
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--audience", "not-an-op")
		require.Error(t, err)

		// Invalid --old-key / --new-key (wrong prefix, public key only without seed in keystore, mismatched old-key)
		uKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
		uSeed, _ := uKP.Seed()
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--old-key", string(uSeed))
		require.Error(t, err)
		otherAcc, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		otherAccSeed, _ := otherAcc.Seed()
		otherAccPub, _ := otherAcc.PublicKey()
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--old-key", otherAccPub)
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--old-key", string(otherAccSeed))
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--new-key", "not-a-key")
		require.Error(t, err)

		// Reusing A2's key as --new-key for A1 is rejected (via keystore lookup by public ID)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--new-key", a2Claim.Subject)
		require.Error(t, err)

		// Classical --new-key is rejected
		edAcc, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
		edAccSeed, _ := edAcc.Seed()
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--new-key", string(edAccSeed))
		require.Error(t, err)

		// Public-only Ed25519 --old-key fails (no seed); valid seed succeeds
		a1Seed, err := ts.KeyStore.GetSeed(a1Claim.Subject)
		require.NoError(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--old-key", a1Claim.Subject)
		require.Error(t, err)

		// Roll A1 using -K (KeyPathFlag) as the new account seed + --old-key seed + valid --audience + --auth-expires
		newAccKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		newAccSeed, _ := newAccKP.Seed()
		newAccID, _ := newAccKP.ID()
		_, err = ExecuteCmd(HoistRootFlags(createReIssueAccountCmd()),
			"-a", "A1",
			"--old-key", a1Seed,
			"--audience", opClaim.Subject,
			"--auth-expires", "60d",
			"-K", string(newAccSeed))
		require.NoError(t, err)

		rolledA1, err := ts.Store.ReadAccountClaim("A1")
		require.NoError(t, err)
		require.Equal(t, newAccID, rolledA1.Subject)
		require.Len(t, rolledA1.Predecessors, 1)
		require.Greater(t, rolledA1.Predecessors[0].AuthExpires, int64(0))

		// Reusing A1's own predecessor ID as --new-key is rejected
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1", "--new-key", a1Claim.Subject)
		require.Error(t, err)

		// Rolling without outgoing key in keystore fails with helpful error
		require.NoError(t, ts.KeyStore.Remove(newAccID))
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A1")
		require.Error(t, err)

		// Rolling SYS when operator primary key is removed (only signing key remains) fails upfront
		opSK, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		_, err = ts.KeyStore.Store(opSK)
		require.NoError(t, err)
		opSKPub, _ := opSK.PublicKey()
		_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", opSKPub)
		require.NoError(t, err)
		opSKSeed, _ := opSK.Seed()
		require.NoError(t, ts.KeyStore.Remove(opClaim.Subject))
		_, err = ExecuteCmd(HoistRootFlags(createReIssueAccountCmd()), "--name", "SYS", "-K", string(opSKSeed))
		require.Error(t, err)
	})

	t.Run("reissue operator private-key file keystore ID and strict signing key", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP")
		require.NoError(t, err)
		ts.SwitchOperator(t, "OP")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
		require.NoError(t, err)

		// Non-existent operator name fails
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--name", "NO_SUCH_OP")
		require.Error(t, err)

		// --private-key pointing to a non-operator seed file fails
		tmp := t.TempDir()
		badKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		badSeed, _ := badKP.Seed()
		badFile := filepath.Join(tmp, "bad.nk")
		require.NoError(t, os.WriteFile(badFile, badSeed, 0600))
		_, err = ExecuteCmd(HoistRootFlags(createReIssueOperatorCmd()), "-K", badFile)
		require.Error(t, err)

		// --private-key with nonexistent operator ID fails
		missingOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		missingID, _ := missingOp.ID()
		_, err = ExecuteCmd(HoistRootFlags(createReIssueOperatorCmd()), "-K", missingID)
		require.Error(t, err)

		// --private-key pointing to a valid operator seed file succeeds
		newOp1, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		newOp1Seed, _ := newOp1.Seed()
		newOp1ID, _ := newOp1.ID()
		opFile := filepath.Join(tmp, "op.nk")
		require.NoError(t, os.WriteFile(opFile, newOp1Seed, 0600))
		_, err = ExecuteCmd(HoistRootFlags(createReIssueOperatorCmd()), "--name", "OP", "-K", opFile)
		require.NoError(t, err)
		oc, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, newOp1ID, oc.Subject)

		// --private-key with stored operator canonical ID succeeds
		newOp2, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		_, err = ts.KeyStore.Store(newOp2)
		require.NoError(t, err)
		newOp2ID, _ := newOp2.ID()
		_, err = ExecuteCmd(HoistRootFlags(createReIssueOperatorCmd()), "--name", "OP", "-K", newOp2ID)
		require.NoError(t, err)
		oc, err = ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, newOp2ID, oc.Subject)

		// Strict signing key mode with signing key present re-signs accounts via signing key
		sk, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		_, err = ts.KeyStore.Store(sk)
		require.NoError(t, err)
		skPub, _ := sk.PublicKey()
		skSeed, _ := sk.Seed()
		_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", skPub)
		require.NoError(t, err)
		_, err = ExecuteCmd(HoistRootFlags(createEditAccount()), "--name", "A", "--tag", "t1", "-K", string(skSeed))
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditOperatorCmd(), "--require-signing-keys")
		require.NoError(t, err)
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--name", "OP")
		require.NoError(t, err)
	})
}

func Test_PQMigrateImportAndFixCoverage(t *testing.T) {
	t.Run("migrate with issuer-key users and managed store checks", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		// Create foreign operator + account + user in a separate temp dir (not in this store)
		fOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		fOpPub, _ := fOp.PublicKey()
		fAcc, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		fAccID, _ := fAcc.ID()
		fAccPub, _ := fAcc.PublicKey()
		fUsr, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
		fUsrID, _ := fUsr.ID()
		fUsrPub, _ := fUsr.PublicKey()

		fac := jwt.NewAccountClaims(fAccID)
		fac.Name = "MIG"
		fac.PublicKey = fAccPub
		fAccTok, err := fac.Encode(fOp)
		require.NoError(t, err)
		fuc := jwt.NewUserClaims(fUsrID)
		fuc.Name = "U1"
		fuc.PublicKey = fUsrPub
		fUsrTok, err := fuc.Encode(fAcc)
		require.NoError(t, err)

		extDir := t.TempDir()
		extAccPath := filepath.Join(extDir, "MIG.jwt")
		require.NoError(t, os.WriteFile(extAccPath, []byte(fAccTok), 0600))
		require.NoError(t, os.MkdirAll(filepath.Join(extDir, store.Users), 0700))
		require.NoError(t, os.WriteFile(filepath.Join(extDir, store.Users, "U1.jwt"), []byte(fUsrTok), 0600))

		// Create managed destination operator via local HTTP server serving a PQ operator JWT
		destOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		destOpID, _ := destOp.ID()
		destOpPub, _ := destOp.PublicKey()
		var srvURL string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/jwt/v1/operator") {
				doc := jwt.NewOperatorClaims(destOpID)
				doc.Name = "DEST"
				doc.PublicKey = destOpPub
				doc.AccountServerURL = srvURL + "/jwt/v1/accounts"
				tok, _ := doc.Encode(destOp)
				_, _ = w.Write([]byte(tok))
				return
			}
			// Accept account updates/reads for managed store StoreClaim and return operator-signed JWT
			if strings.HasPrefix(r.URL.Path, "/jwt/v1/accounts") {
				signed, _ := fac.Encode(destOp)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(signed))
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		srvURL = srv.URL

		_, err = ExecuteCmd(createAddOperatorCmd(), "--url", srv.URL+"/jwt/v1/operator")
		require.NoError(t, err)
		ts.SwitchOperator(t, "DEST")
		require.True(t, ts.Store.IsManaged())

		// Missing account key in keystore -> fails Validate
		_, err = ExecuteCmd(createMigrateCmd(), "--url", extAccPath, "--issuer-key", fOpPub)
		require.Error(t, err)

		// Store account key -> migrate into managed store with --issuer-key succeeds and migrates user!
		_, err = ts.KeyStore.Store(fAcc)
		require.NoError(t, err)
		_, err = ExecuteCmd(createMigrateCmd(), "--url", extAccPath, "--issuer-key", fOpPub)
		require.NoError(t, err)
		require.True(t, ts.Store.HasAccount("MIG"))
		uc, err := ts.Store.ReadUserClaim("MIG", "U1")
		require.NoError(t, err)
		require.Equal(t, fUsrID, uc.Subject)

		// Managed store rejects reissue account
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "MIG")
		require.Error(t, err)

		// Managed store rejects importing self-signed account
		ssAccTok, err := fac.Encode(fAcc)
		require.NoError(t, err)
		ssPath := filepath.Join(extDir, "selfsigned.jwt")
		require.NoError(t, os.WriteFile(ssPath, []byte(ssAccTok), 0600))
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", ssPath, "--overwrite")
		require.Error(t, err)

		// Migrating again without --force fails
		_, err = ExecuteCmd(createMigrateCmd(), "--url", extAccPath, "--issuer-key", fOpPub)
		require.Error(t, err)

		// Migrating onto itself fails
		selfPath := filepath.Join(ts.Store.Dir, store.Accounts, "MIG", "MIG.jwt")
		_, err = ExecuteCmd(createMigrateCmd(), "--url", selfPath)
		require.Error(t, err)

		// Non-account JWT with --issuer-key fails
		usrOnlyPath := filepath.Join(extDir, "U1only.jwt")
		require.NoError(t, os.WriteFile(usrOnlyPath, []byte(fUsrTok), 0600))
		_, err = ExecuteCmd(createMigrateCmd(), "--url", usrOnlyPath, "--issuer-key", fAccPub)
		require.Error(t, err)

		// Invalid --url
		_, err = ExecuteCmd(createMigrateCmd(), "--url", filepath.Join(extDir, "missing.jwt"))
		require.Error(t, err)
	})

	t.Run("import account self-signed rollover LinkedAt preservation and errors", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--sys")
		require.NoError(t, err)
		ts.SwitchOperator(t, "OP")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "ROLL", "--alg", "ed25519")
		require.NoError(t, err)

		opClaim, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		oldAC, err := ts.Store.ReadAccountClaim("ROLL")
		require.NoError(t, err)
		oldKP, err := ts.KeyStore.GetKeyPair(oldAC.Subject)
		require.NoError(t, err)

		// Build a valid self-signed rollover request from oldAC -> newKP1
		newKP1, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		newID1, _ := newKP1.ID()
		newPub1, _ := newKP1.PublicKey()
		sc1 := jwt.NewSuccessionClaims(newID1)
		sc1.Audience = opClaim.Subject
		sc1.Expires = time.Now().Add(24 * time.Hour).Unix()
		sc1Tok, err := sc1.Encode(oldKP)
		require.NoError(t, err)

		req1 := jwt.NewAccountClaims(newID1)
		req1.Name = "ROLL"
		req1.PublicKey = newPub1
		req1.Predecessors = []jwt.AccountPredecessor{{Account: oldAC.Subject, Token: sc1Tok}}
		req1Tok, err := req1.Encode(newKP1)
		require.NoError(t, err)

		tmp := t.TempDir()
		req1Path := filepath.Join(tmp, "roll1.jwt")
		require.NoError(t, os.WriteFile(req1Path, []byte(req1Tok), 0600))

		// Without --overwrite fails (account already exists)
		out, err := ExecuteCmd(createImportAccountCmd(), "--file", req1Path)
		require.Error(t, err)
		require.Contains(t, out.Err, "overwrite")

		// With --overwrite succeeds and operator stamps LinkedAt
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", req1Path, "--overwrite")
		require.NoError(t, err)
		imported1, err := ts.Store.ReadAccountClaim("ROLL")
		require.NoError(t, err)
		require.Equal(t, newID1, imported1.Subject)
		require.Len(t, imported1.Predecessors, 1)
		firstLinkedAt := imported1.Predecessors[0].LinkedAt
		require.Greater(t, firstLinkedAt, int64(0))

		// Second hop rollover preserves first LinkedAt
		newKP2, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
		newID2, _ := newKP2.ID()
		newPub2, _ := newKP2.PublicKey()
		sc2 := jwt.NewSuccessionClaims(newID2)
		sc2.PublicKey = newPub1
		sc2.Audience = opClaim.Subject
		sc2.Expires = time.Now().Add(24 * time.Hour).Unix()
		sc2Tok, err := sc2.Encode(newKP1)
		require.NoError(t, err)

		req2 := jwt.NewAccountClaims(newID2)
		req2.Name = "ROLL"
		req2.PublicKey = newPub2
		req2.Predecessors = []jwt.AccountPredecessor{
			{Account: oldAC.Subject, Token: sc1Tok, LinkedAt: firstLinkedAt},
			{Account: newID1, Token: sc2Tok},
		}
		req2Tok, err := req2.Encode(newKP2)
		require.NoError(t, err)
		req2Path := filepath.Join(tmp, "roll2.jwt")
		require.NoError(t, os.WriteFile(req2Path, []byte(req2Tok), 0600))

		_, err = ExecuteCmd(createImportAccountCmd(), "--file", req2Path, "--overwrite")
		require.NoError(t, err)
		imported2, err := ts.Store.ReadAccountClaim("ROLL")
		require.NoError(t, err)
		require.Equal(t, newID2, imported2.Subject)
		require.Len(t, imported2.Predecessors, 2)
		require.Equal(t, firstLinkedAt, imported2.Predecessors[0].LinkedAt)

		// Name collision without succession link is rejected
		unrelatedKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		unrelatedID, _ := unrelatedKP.ID()
		unrelatedPub, _ := unrelatedKP.PublicKey()
		uac := jwt.NewAccountClaims(unrelatedID)
		uac.Name = "ROLL"
		uac.PublicKey = unrelatedPub
		uacTok, err := uac.Encode(unrelatedKP)
		require.NoError(t, err)
		collPath := filepath.Join(tmp, "coll.jwt")
		require.NoError(t, os.WriteFile(collPath, []byte(uacTok), 0600))
		out, err = ExecuteCmd(createImportAccountCmd(), "--file", collPath, "--overwrite")
		require.Error(t, err)
		require.Contains(t, out.Err, "name collision")

		// Fresh self-signed rolled account (no existingPrior) with wrong operator audience is rejected
		otherOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		otherOpID, _ := otherOp.ID()
		badSC := jwt.NewSuccessionClaims(unrelatedID)
		badSC.Audience = otherOpID
		badSC.Expires = time.Now().Add(time.Hour).Unix()
		badSCTok, err := badSC.Encode(oldKP)
		require.NoError(t, err)
		freshBad := jwt.NewAccountClaims(unrelatedID)
		freshBad.Name = "FRESH_BAD"
		freshBad.PublicKey = unrelatedPub
		freshBad.Predecessors = []jwt.AccountPredecessor{{Account: oldAC.Subject, Token: badSCTok}}
		freshBadTok, err := freshBad.Encode(unrelatedKP)
		require.NoError(t, err)
		freshBadPath := filepath.Join(tmp, "fresh_bad.jwt")
		require.NoError(t, os.WriteFile(freshBadPath, []byte(freshBadTok), 0600))
		out, err = ExecuteCmd(createImportAccountCmd(), "--file", freshBadPath)
		require.Error(t, err)
		require.Contains(t, out.Err, "invalid rollover succession request")

		// Non-account JWT with --issuer-key fails
		usrKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
		usrID, _ := usrKP.ID()
		usrPub, _ := usrKP.PublicKey()
		uc := jwt.NewUserClaims(usrID)
		uc.Name = "U"
		uc.PublicKey = usrPub
		ucTok, err := uc.Encode(unrelatedKP)
		require.NoError(t, err)
		ucPath := filepath.Join(tmp, "u.jwt")
		require.NoError(t, os.WriteFile(ucPath, []byte(ucTok), 0600))
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", ucPath, "--issuer-key", unrelatedPub)
		require.Error(t, err)
	})

	t.Run("nsc fix rebuilds PQ operator account and user tree", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "FIXOP")
		require.NoError(t, err)
		ts.SwitchOperator(t, "FIXOP")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "FIXACC")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "FIXACC", "--name", "FIXUSR")
		require.NoError(t, err)

		// Put a bogus/unverifiable JWT in the input dir to exercise error paths too
		inDir := t.TempDir()
		opRaw, _ := ts.Store.ReadRawOperatorClaim()
		accRaw, _ := ts.Store.ReadRawAccountClaim("FIXACC")
		usrRaw, _ := ts.Store.ReadRawUserClaim("FIXACC", "FIXUSR")
		require.NoError(t, os.WriteFile(filepath.Join(inDir, "op.jwt"), opRaw, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(inDir, "acc.jwt"), accRaw, 0600))
		require.NoError(t, os.WriteFile(filepath.Join(inDir, "usr.jwt"), usrRaw, 0600))

		// Copy .nk keys into inDir
		opID := ts.GetOperatorPublicKey(t)
		accID := ts.GetAccountPublicKey(t, "FIXACC")
		usrID := ts.GetUserPublicKey(t, "FIXACC", "FIXUSR")
		for name, id := range map[string]string{"op.nk": opID, "acc.nk": accID, "usr.nk": usrID} {
			seed, serr := ts.KeyStore.GetSeed(id)
			require.NoError(t, serr)
			require.NoError(t, os.WriteFile(filepath.Join(inDir, name), []byte(seed), 0600))
		}

		outDir := filepath.Join(t.TempDir(), "rebuilt")
		_, err = ExecuteCmd(createFixCmd(), "--in", inDir, "--out", outDir)
		require.NoError(t, err)

		// Verify the rebuilt store contains the PQ operator, account, and user
		rebuiltStore, err := store.LoadStore(filepath.Join(outDir, "operators", "FIXOP"))
		require.NoError(t, err)
		oc, err := rebuiltStore.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, opID, oc.Subject)
		ac, err := rebuiltStore.ReadAccountClaim("FIXACC")
		require.NoError(t, err)
		require.Equal(t, accID, ac.Subject)
		uc, err := rebuiltStore.ReadUserClaim("FIXACC", "FIXUSR")
		require.NoError(t, err)
		require.Equal(t, usrID, uc.Subject)

		// Direct unit checks on FixCmd helpers for error/fallback branches
		fc := &FixCmd{
			Keys:      map[string]string{},
			Operators: map[string]*OT{},
		}
		edOp, _ := nkeys.CreateOperator()
		edOpPub, _ := edOp.PublicKey()
		pub, ok := fc.resolveIssuerKey(edOpPub)
		require.True(t, ok)
		require.Equal(t, edOpPub, pub)

		pqOp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		pqOpID, _ := pqOp.ID()
		pqOpPub, _ := pqOp.PublicKey()
		pqOpSeed, _ := pqOp.Seed()
		fc.Keys[pqOpID] = string(pqOpSeed)
		pub, ok = fc.resolveIssuerKey(pqOpID)
		require.True(t, ok)
		require.Equal(t, pqOpPub, pub)

		_, ok = fc.resolveIssuerKey("ONOTFOUND")
		require.False(t, ok)

		_, err = fc.decodeClaimToken("not-a-jwt")
		require.Error(t, err)
		_, err = fc.decodeUserJwtToken(strings.TrimSpace(string(opRaw)))
		require.Error(t, err)
	})
}

func Test_PQSigningKeysEditorAndAlgCoverage(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP")
	require.NoError(t, err)
	ts.SwitchOperator(t, "OP")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)

	// SigningKeysParams.resolve with "generate" (default PQ, explicit alg, and curve when not FIPS)
	skp := &SigningKeysParams{kind: nkeys.PrefixByteAccount}
	kp, err := skp.resolve("generate")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, kp.Algorithm())

	if !fips.Enforced() {
		curveSKP := &SigningKeysParams{kind: nkeys.PrefixByteCurve}
		ckp, err := curveSKP.resolve("generate")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgXWingMLDSA44, ckp.Algorithm())
	}

	// Resolving canonical ID present in keystore succeeds; absent PQ ID returns descriptive error
	kpID, _ := kp.ID()
	resolved, err := skp.resolve(kpID)
	require.NoError(t, err)
	require.True(t, store.Match(kpID, resolved))

	missingKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	missingID, _ := missingKP.ID()
	_, err = skp.resolve(missingID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot be used without its full public key")

	_, err = skp.resolve("")
	require.Error(t, err)

	// alg.go default helpers
	require.Equal(t, nkeys.AlgMLDSA44, signingAlgFromKey(""))
	if !fips.Enforced() {
		_, err = createPairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgX25519, "test")
		require.NoError(t, err)
	}
}

func Test_PQFixCredsDescribeAndSysRolloverImport(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--sys")
	require.NoError(t, err)
	ts.SwitchOperator(t, "OP")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "APP")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "APP", "--name", "U1")
	require.NoError(t, err)

	// nsc fix --creds with PQ .creds file
	inDir := filepath.Join(ts.Dir, "fix_creds_in")
	require.NoError(t, os.MkdirAll(inDir, 0700))
	opRaw, _ := ts.Store.ReadRawOperatorClaim()
	accRaw, _ := ts.Store.ReadRawAccountClaim("APP")
	usrRaw, _ := ts.Store.ReadRawUserClaim("APP", "U1")
	require.NoError(t, os.WriteFile(filepath.Join(inDir, "op.jwt"), opRaw, 0600))
	require.NoError(t, os.WriteFile(filepath.Join(inDir, "app.jwt"), accRaw, 0600))
	opID := ts.GetOperatorPublicKey(t)
	accID := ts.GetAccountPublicKey(t, "APP")
	usrID := ts.GetUserPublicKey(t, "APP", "U1")
	uSeed, err := ts.KeyStore.GetSeed(usrID)
	require.NoError(t, err)
	credsBytes, err := jwt.FormatUserConfig(strings.TrimSpace(string(usrRaw)), []byte(uSeed))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(inDir, "u1.creds"), credsBytes, 0600))
	for name, id := range map[string]string{"op.nk": opID, "app.nk": accID} {
		seed, serr := ts.KeyStore.GetSeed(id)
		require.NoError(t, serr)
		require.NoError(t, os.WriteFile(filepath.Join(inDir, name), []byte(seed), 0600))
	}
	outDir := filepath.Join(ts.Dir, "fix_creds_out")
	_, err = ExecuteCmd(createFixCmd(), "--creds", "--in", inDir, "--out", outDir)
	require.NoError(t, err)
	rebuilt, err := store.LoadStore(filepath.Join(outDir, "operators", "OP"))
	require.NoError(t, err)
	uc, err := rebuilt.ReadUserClaim("APP", "U1")
	require.NoError(t, err)
	require.Equal(t, usrID, uc.Subject)

	// Restore keystore path changed by nsc fix before continuing with ts
	store.KeyStorePath = ts.KeysDir

	// Describe PQ operator, account, user, and raw succession/foreign JWT files
	_, err = ExecuteCmd(createDescribeOperatorCmd())
	require.NoError(t, err)
	_, err = ExecuteCmd(createDescribeAccountCmd(), "--name", "APP")
	require.NoError(t, err)
	_, err = ExecuteCmd(createDescribeUserCmd(), "--account", "APP", "--name", "U1")
	require.NoError(t, err)

	oldSysAC, err := ts.Store.ReadAccountClaim("SYS")
	require.NoError(t, err)
	oldSysKP, err := ts.KeyStore.GetKeyPair(oldSysAC.Subject)
	require.NoError(t, err)
	newSysKP, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	newSysID, _ := newSysKP.ID()
	newSysPub, _ := newSysKP.PublicKey()
	sc := jwt.NewSuccessionClaims(newSysID)
	sc.PublicKey, _ = oldSysKP.PublicKey()
	sc.Audience = opID
	sc.Expires = time.Now().Add(24 * time.Hour).Unix()
	scTok, err := sc.Encode(oldSysKP)
	require.NoError(t, err)

	scPath := filepath.Join(ts.Dir, "sc.jwt")
	require.NoError(t, os.WriteFile(scPath, []byte(scTok), 0600))
	out, err := ExecuteCmd(createDescribeJwtCmd(), "--file", scPath)
	require.NoError(t, err)
	require.Contains(t, out.Out, newSysID)

	// Importing a rolled SYS account when operator primary key is absent from keystore fails cleanly
	opSK, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	_, err = ts.KeyStore.Store(opSK)
	require.NoError(t, err)
	opSKPub, _ := opSK.PublicKey()
	opSKSeed, _ := opSK.Seed()
	_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", opSKPub)
	require.NoError(t, err)

	rolledSys := jwt.NewAccountClaims(newSysID)
	rolledSys.Name = "SYS"
	rolledSys.PublicKey = newSysPub
	rolledSys.Predecessors = []jwt.AccountPredecessor{{Account: oldSysAC.Subject, Token: scTok}}
	rolledSysTok, err := rolledSys.Encode(newSysKP)
	require.NoError(t, err)
	rolledSysPath := filepath.Join(ts.Dir, "rolled_sys.jwt")
	require.NoError(t, os.WriteFile(rolledSysPath, []byte(rolledSysTok), 0600))

	require.NoError(t, ts.KeyStore.Remove(opID))
	out, err = ExecuteCmd(HoistRootFlags(createImportAccountCmd()), "--file", rolledSysPath, "--overwrite", "-K", string(opSKSeed))
	require.Error(t, err)
	require.Contains(t, out.Err, "operator primary private key")
}
