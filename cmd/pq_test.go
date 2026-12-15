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
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/internal/fips"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func reloadTestStore(t *testing.T, ts *TestStore, opName string) {
	t.Helper()
	var err error
	ts.Store, err = GetConfig().LoadStore(opName)
	require.NoError(t, err)
	ts.KeyStore = store.NewKeyStore(opName)
}

func Test_PQ2GreenfieldDefaultsAndWarnings(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// Greenfield operator defaults to ML-DSA-44 and emits best-practice signing-key warning.
	out, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP")
	require.NoError(t, err)
	require.Contains(t, out.Err+out.Out, "no signing keys")
	reloadTestStore(t, ts, "OP")

	op, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(op.Subject))
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(op.PublicKey))

	// Greenfield account inherits ML-DSA-44 and emits both root-signer and no-signing-key warnings.
	out, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	combined := out.Err + out.Out
	require.Contains(t, combined, "operator root key")
	require.Contains(t, combined, "has no signing keys")

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(ac.Subject))
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(ac.PublicKey))

	// Greenfield user inherits ML-DSA-44 and emits account principal key warning.
	out, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	require.Contains(t, out.Err+out.Out, "account principal key")

	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(uc.Subject))

	// Explicit --alg overrides work for signing keys and generated nkeys.
	_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate", "--alg", "mldsa87")
	require.NoError(t, err)
	op, err = ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Len(t, op.SigningKeys, 1)
	require.Equal(t, nkeys.AlgMLDSA87, nkeys.Algorithm(op.SigningKeys[0]))

	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate", "--alg", "mldsa65")
	require.NoError(t, err)
	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Len(t, ac.SigningKeys, 1)
	for sk := range ac.SigningKeys {
		require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(sk))
	}

	// Generate nkey respects --alg.
	genOut, err := ExecuteCmd(createGenerateNKeyCmd(), "-u", "--alg", "mldsa87")
	require.NoError(t, err)
	require.Contains(t, genOut.Out, "UPQ5")

	// Auth callout curve generation defaults to X-Wing for PQ accounts (FIPS 140-3 compliant).
	_, err = ExecuteCmd(createEditAuthorizationCallout(), "--account", "A", "--auth-user", uc.Subject, "--curve", "generate")
	require.NoError(t, err)
	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgXWingMLDSA44, nkeys.Algorithm(ac.Authorization.XKey))
	if fips.Enforced() {
		_, err = ExecuteCmd(createGenerateNKeyCmd(), "-x", "--alg", "x25519")
		require.Error(t, err)
	}
}

func Test_PQ2AdaptiveInheritanceClassicalAndMLDSA65(t *testing.T) {
	t.Run("classical", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "CL", "--alg", "ed25519")
		require.NoError(t, err)
		reloadTestStore(t, ts, "CL")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U")
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
		require.NoError(t, err)

		ac, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(ac.Subject))
		require.Empty(t, ac.PublicKey)
		for sk := range ac.SigningKeys {
			require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(sk))
		}

		uc, err := ts.Store.ReadUserClaim("A", "U")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(uc.Subject))
	})

	t.Run("mldsa65", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "PQ65", "--alg", "mldsa65")
		require.NoError(t, err)
		reloadTestStore(t, ts, "PQ65")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U")
		require.NoError(t, err)

		ac, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(ac.Subject))

		uc, err := ts.Store.ReadUserClaim("A", "U")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(uc.Subject))
	})
}

func Test_PQ2OperatorRotationAndSIGHUPHotReload(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// Start with classical Ed25519 operator + SYS + account A + user U.
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "ed25519", "--sys")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)

	oldOp, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	oldOpRaw, err := ts.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(oldOp.Subject))

	// Generate initial server config with classical operator & memory resolver.
	confDir := filepath.Join(ts.Dir, "srv")
	require.NoError(t, os.MkdirAll(confDir, 0700))
	opFile := filepath.Join(confDir, "O.jwt")
	require.NoError(t, os.WriteFile(opFile, oldOpRaw, 0600))
	sysRaw, err := ts.Store.ReadRawAccountClaim("SYS")
	require.NoError(t, err)
	aRaw, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	aClaim, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)

	confFile := filepath.Join(confDir, "nats.conf")
	confContent := "listen: 127.0.0.1:-1\n" +
		"operator: '" + filepath.ToSlash(opFile) + "'\n" +
		"system_account: " + oldOp.SystemAccount + "\n" +
		"resolver: MEMORY\n" +
		"resolver_preload: {\n" +
		"  " + oldOp.SystemAccount + ": " + strings.TrimSpace(string(sysRaw)) + "\n" +
		"  " + aClaim.Subject + ": " + strings.TrimSpace(string(aRaw)) + "\n" +
		"}\n"
	require.NoError(t, os.WriteFile(confFile, []byte(confContent), 0600))

	opts, err := server.ProcessConfigFile(confFile)
	require.NoError(t, err)
	opts.NoLog = true
	opts.NoSigs = true
	srv, err := server.NewServer(opts)
	require.NoError(t, err)
	go srv.Start()
	require.True(t, srv.ReadyForConnections(5*time.Second))
	defer srv.Shutdown()

	// Connect classical user U before operator rotation.
	uCreds := ts.KeyStore.CalcUserCredsPath("A", "U")
	nc, err := nats.Connect(srv.ClientURL(), userCredentialsOption(uCreds))
	require.NoError(t, err)
	defer nc.Close()

	// Verify --force + --output-file is rejected.
	rotFile := filepath.Join(ts.Dir, "op_rot.jwt")
	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--force", "-o", rotFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "cannot be combined")

	// Verify --output-file with --convert-to-signing-key=false is rejected.
	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--convert-to-signing-key=false", "-o", rotFile)
	require.Error(t, err)
	require.Contains(t, err.Error(), "retaining the outgoing operator key")

	// Reissue operator Ed25519 -> ML-DSA-44, retaining O_old in SigningKeys and writing the new Operator JWT.
	out, err := ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "-o", rotFile)
	require.NoError(t, err)
	require.Contains(t, out.Out, "wrote operator JWT")

	rotBytes, err := os.ReadFile(rotFile)
	require.NoError(t, err)
	newOpFromFile, err := jwt.DecodeOperatorClaims(strings.TrimSpace(string(rotBytes)))
	require.NoError(t, err)
	require.Equal(t, oldOp.SystemAccount, newOpFromFile.SystemAccount)
	require.True(t, newOpFromFile.SigningKeys.Contains(oldOp.Subject))
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(newOpFromFile.Subject))

	// Describe the reissued Operator JWT via `nsc describe jwt -f`.
	descOut, err := ExecuteCmd(createDescribeJwtCmd(), "-f", rotFile)
	require.NoError(t, err)
	require.Contains(t, descOut.Out, newOpFromFile.Subject)
	require.Contains(t, descOut.Out, oldOp.Subject)

	// Changing operator subject on SIGHUP is rejected (requires rolling restart);
	// existing client U stays connected.
	require.NoError(t, os.WriteFile(opFile, rotBytes, 0600))
	require.Error(t, srv.Reload())
	require.NoError(t, nc.Flush())
	_ = oldOpRaw

	// Cannot downgrade PQ operator back to Ed25519 without --force.
	downOut, err := ExecuteCmd(createReIssueOperatorCmd(), "--alg", "ed25519")
	require.Error(t, err)
	require.Contains(t, downOut.Err+downOut.Out, "cannot downgrade post-quantum operator")

	// Test missing O_old private key requires --force (lost-key disaster recovery).
	curOp, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.NoError(t, ts.KeyStore.Remove(curOp.Subject))

	missOut, err := ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa65")
	require.Error(t, err)
	require.Contains(t, missOut.Err+missOut.Out, "outgoing operator root private key")

	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa65", "--convert-to-signing-key", "--force")
	require.NoError(t, err)
}

func Test_PQ2AccountRotationImmutableSubAndImportRotation(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// Classical Ed25519 operator + SYS + classical account A + classical user U_old.
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "ed25519", "--sys")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_old")
	require.NoError(t, err)
	_, err = ExecuteCmd(createAddExportCmd(), "--account", "A", "--subject", "priv.>", "--private")
	require.NoError(t, err)

	origAC, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	origSub := origAC.Subject
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(origSub))

	// Attempting to rotate account while operator is still Ed25519 fails cleanly.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44")
	require.Error(t, err)
	require.Contains(t, err.Error(), "post-quantum operator")
	require.Contains(t, err.Error(), "`nsc reissue operator --alg mldsa44 --convert-to-signing-key`")

	// Upgrade operator to ML-DSA-44 and re-sign A (and SYS) under PQ operator.
	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44")
	require.NoError(t, err)

	// Rotate account A principal key: A_old -> P1 (ML-DSA-44), keeping A_old in signing_keys.
	rot1File := filepath.Join(ts.Dir, "acc_rot1.jwt")
	rotOut, err := ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44", "--keep-previous-signing-key", "-o", rot1File)
	require.NoError(t, err)
	require.Contains(t, rotOut.Out, "ID "+origSub+" unchanged")
	require.Contains(t, rotOut.Err+rotOut.Out, "outgoing classical key")

	ac1, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, origSub, ac1.Subject, "account sub MUST stay immutable")
	p1ID := ac1.PrincipalID()
	require.NotEqual(t, origSub, p1ID)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(ac1.PublicKey))
	require.True(t, ac1.SigningKeys.Contains(origSub))

	// Describe account shows Principal Key and ML-DSA algorithm; describe jwt renders the reissued Account JWT.
	descAcc, err := ExecuteCmd(createDescribeAccountCmd(), "--name", "A")
	require.NoError(t, err)
	require.Contains(t, descAcc.Out, origSub)
	require.Contains(t, descAcc.Out, p1ID)
	require.Contains(t, descAcc.Out, "ml-dsa-44")

	descRot, err := ExecuteCmd(createDescribeJwtCmd(), "-f", rot1File)
	require.NoError(t, err)
	require.Contains(t, descRot.Out, origSub)
	require.Contains(t, descRot.Out, p1ID)

	// Key listing includes rotated principal P1 and does NOT flag P1 as unreferenced.
	listAll, err := ExecuteCmd(createListKeysCmd(), "--all")
	require.NoError(t, err)
	require.Contains(t, listAll.Out, origSub)
	require.Contains(t, listAll.Out, p1ID)

	listUnref, err := ExecuteCmd(createListKeysCmd(), "--all", "--not-referenced")
	require.NoError(t, err)
	require.NotContains(t, listUnref.Out, p1ID)

	// Add new user u_pq: auto-resolves P1 via PrincipalID() and auto-sets IssuerAccount = origSub!
	addUserOut, err := ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_pq")
	require.NoError(t, err)
	require.Contains(t, addUserOut.Err+addUserOut.Out, "account principal key")

	uPQ, err := ts.Store.ReadUserClaim("A", "u_pq")
	require.NoError(t, err)
	require.Equal(t, p1ID, uPQ.Issuer)
	require.Equal(t, origSub, uPQ.IssuerAccount)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(uPQ.Subject))

	// Edit user u_pq keeps IssuerAccount = origSub.
	_, err = ExecuteCmd(createEditUserCmd(), "--account", "A", "--name", "u_pq", "--tag", "pq-migrated")
	require.NoError(t, err)
	uPQ, err = ts.Store.ReadUserClaim("A", "u_pq")
	require.NoError(t, err)
	require.Equal(t, p1ID, uPQ.Issuer)
	require.Equal(t, origSub, uPQ.IssuerAccount)

	// Generate activation signed by P1 auto-sets IssuerAccount = origSub.
	targetKP, err := nkeys.CreateAccount()
	require.NoError(t, err)
	targetID, err := targetKP.ID()
	require.NoError(t, err)
	actFile := filepath.Join(ts.Dir, "act.jwt")
	_, err = ExecuteCmd(createGenerateActivationCmd(), "--account", "A", "--subject", "priv.foo", "--target-account", targetID, "-o", actFile)
	require.NoError(t, err)
	actData, err := os.ReadFile(actFile)
	require.NoError(t, err)
	actTok, err := jwt.ParseDecoratedJWT(actData)
	require.NoError(t, err)
	actClaim, err := ts.Store.DecodeActivationClaims(actTok, "A")
	require.NoError(t, err)
	require.Equal(t, p1ID, actClaim.Issuer)
	require.Equal(t, origSub, actClaim.IssuerAccount)

	// End-to-end embedded nats-server test: both u_old (classical) and u_pq (ML-DSA) connect!
	serverConf := filepath.Join(ts.Dir, "nats.conf")
	_, err = ExecuteCmd(createServerConfigCmd(), "--nats-resolver", "--config-file", serverConf)
	require.NoError(t, err)
	confBytes, err := os.ReadFile(serverConf)
	require.NoError(t, err)
	jwtDir := filepath.Join(ts.Dir, "jwt")
	require.NoError(t, os.WriteFile(serverConf, []byte(strings.ReplaceAll(string(confBytes), "dir: './jwt'", "dir: '"+filepath.ToSlash(jwtDir)+"'")), 0600))
	ports := ts.RunServerWithConfig(t, serverConf)
	natsURL := ports.Nats[0]
	for _, u := range ports.Nats {
		if strings.Contains(u, "127.0.0.1") {
			natsURL = u
			break
		}
	}
	_, err = ExecuteCmd(createEditOperatorCmd(), "--account-jwt-server-url", natsURL)
	require.NoError(t, err)
	_, err = ExecuteCmd(createPushCmd(), "--all")
	require.NoError(t, err)

	ncOld, err := nats.Connect(natsURL, userCredentialsOption(ts.KeyStore.CalcUserCredsPath("A", "u_old")))
	require.NoError(t, err)
	ncOld.Close()

	ncPQ, err := nats.Connect(natsURL, userCredentialsOption(ts.KeyStore.CalcUserCredsPath("A", "u_pq")))
	require.NoError(t, err)
	ncPQ.Close()

	// Remove outgoing classical key A_old from signing_keys and push -> u_old rejected, u_pq succeeds!
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-sk", origSub)
	require.NoError(t, err)
	_, err = ExecuteCmd(createPushCmd(), "-a", "A")
	require.NoError(t, err)

	_, err = nats.Connect(natsURL, userCredentialsOption(ts.KeyStore.CalcUserCredsPath("A", "u_old")), nats.NoReconnect())
	require.Error(t, err)

	ncPQ2, err := nats.Connect(natsURL, userCredentialsOption(ts.KeyStore.CalcUserCredsPath("A", "u_pq")))
	require.NoError(t, err)
	ncPQ2.Close()

	// PQ -> PQ principal rotation (P1 -> P2, ML-DSA-65) applied via `nsc import account --file <rot2.jwt>`.
	storedRaw1, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	p1KP, err := ts.KeyStore.GetKeyPair(p1ID)
	require.NoError(t, err)
	p2KP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	require.NoError(t, err)
	p2ID, err := p2KP.ID()
	require.NoError(t, err)
	p2Pub, err := p2KP.PublicKey()
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(p2KP)
	require.NoError(t, err)

	opNow, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	opKP, err := ts.KeyStore.GetKeyPair(opNow.Subject)
	require.NoError(t, err)
	_ = storedRaw1
	_ = p1KP

	// First verify importing an account-signed draft trying to change principal key is rejected!
	csr2 := jwt.NewAccountClaims(origSub)
	csr2.Name = "A"
	require.NoError(t, csr2.SetPrincipal(p2Pub))
	csr2Tok, err := csr2.Encode(p2KP)
	require.NoError(t, err)
	csr2File := filepath.Join(ts.Dir, "csr2.jwt")
	require.NoError(t, os.WriteFile(csr2File, []byte(csr2Tok), 0600))
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", csr2File, "--overwrite")
	require.Error(t, err)

	// Operator-signed PQ -> PQ principal rollover imports cleanly!
	opSignedP2Tok, err := csr2.Encode(opKP)
	require.NoError(t, err)
	opSignedP2File := filepath.Join(ts.Dir, "op_signed_p2.jwt")
	require.NoError(t, os.WriteFile(opSignedP2File, []byte(opSignedP2Tok), 0600))
	impOut, err := ExecuteCmd(createImportAccountCmd(), "--file", opSignedP2File, "--overwrite")
	require.NoError(t, err)
	require.Contains(t, impOut.Out, "was successfully imported")

	ac2, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, origSub, ac2.Subject)
	require.Equal(t, p2ID, ac2.PrincipalID())
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(ac2.PublicKey))

	// Verify `nsc fix` preserves rotated principal key P2 into a rebuilt keystore
	// after retiring old users and issuing a new user under P2.
	require.NoError(t, ts.Store.Delete(store.Accounts, "A", store.Users, store.JwtName("u_old")))
	require.NoError(t, ts.Store.Delete(store.Accounts, "A", store.Users, store.JwtName("u_pq")))
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_p2")
	require.NoError(t, err)

	fixOutDir := filepath.Join(ts.Dir, "fixed")
	_, err = ExecuteCmd(createFixCmd(), "--in", ts.StoreDir, "--in", ts.KeysDir, "--out", fixOutDir)
	require.NoError(t, err)
	fixedKS := store.NewKeyStore("O")
	require.True(t, fixedKS.HasPrivateKey(p2ID))
}

func Test_PQ2ManagedStoreAccountRotationAndBuilders(t *testing.T) {
	// 1. Create a PQ operator store + classical account A signed by PQ operator,
	// then set up a managed store copy (without operator private key) and verify
	// `nsc reissue account -o acc.jwt` fails cleanly without operator signing keys.
	tsOp := NewEmptyStore(t)
	defer tsOp.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "MNGOP", "--alg", "mldsa44", "--sys")
	require.NoError(t, err)
	reloadTestStore(t, tsOp, "MNGOP")

	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.NoError(t, err)
	origAC, err := tsOp.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	oldAccKP, err := tsOp.KeyStore.GetKeyPair(origAC.Subject)
	require.NoError(t, err)

	opRaw, err := tsOp.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	accRaw, err := tsOp.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	sysRaw, err := tsOp.Store.ReadRawAccountClaim("SYS")
	require.NoError(t, err)
	opClaim, err := tsOp.Store.ReadOperatorClaim()
	require.NoError(t, err)

	// Exercise MemResolverConfigBuilder, NatsResolverConfigBuilder, and NKeyConfigBuilder
	// with deferred account-before-operator ordering.
	mem := NewMemResolverConfigBuilder()
	require.NoError(t, mem.SetSystemAccount(opClaim.SystemAccount))
	require.NoError(t, mem.Add(accRaw))
	require.NoError(t, mem.Add(sysRaw))
	require.NoError(t, mem.Add(opRaw))
	memConf, err := mem.Generate()
	require.NoError(t, err)
	require.Contains(t, string(memConf), origAC.Subject)

	nr := NewNatsResolverConfigBuilder(false)
	require.NoError(t, nr.SetSystemAccount(opClaim.SystemAccount))
	require.NoError(t, nr.Add(sysRaw))
	require.NoError(t, nr.Add(opRaw))
	nrConf, err := nr.Generate()
	require.NoError(t, err)
	require.Contains(t, string(nrConf), opClaim.SystemAccount)

	nk := NewNKeyConfigBuilder()
	require.NoError(t, nk.Add(accRaw))
	require.NoError(t, nk.Add(opRaw))
	nkConf, err := nk.Generate()
	require.NoError(t, err)
	require.Contains(t, string(nkConf), "accounts")

	// Set up managed store (import operator JWT only, no operator private key).
	opFile := filepath.Join(tsOp.Dir, "MNGOP.jwt")
	require.NoError(t, os.WriteFile(opFile, opRaw, 0600))
	accFile := filepath.Join(tsOp.Dir, "A.jwt")
	require.NoError(t, os.WriteFile(accFile, accRaw, 0600))

	tsManaged := NewEmptyStore(t)
	defer tsManaged.Done(t)
	_, err = ExecuteCmd(createAddOperatorCmd(), "--url", opFile)
	require.NoError(t, err)
	reloadTestStore(t, tsManaged, "MNGOP")
	require.True(t, tsManaged.Store.IsManaged())

	_, err = ExecuteCmd(createImportAccountCmd(), "--file", accFile)
	require.NoError(t, err)
	_, err = tsManaged.KeyStore.Store(oldAccKP)
	require.NoError(t, err)

	// Managed store requires --output-file.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44")
	require.Error(t, err)
	require.Contains(t, err.Error(), "--output-file")

	// Managed store writes a rotation request without mutating the local account JWT.
	rotFile := filepath.Join(tsManaged.Dir, "managed_rot.jwt")
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44", "-o", rotFile)
	require.NoError(t, err)
	stillOld, err := tsManaged.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Empty(t, stillOld.PublicKey)

	// The file holds a request that the outgoing principal key signed. It
	// names the account and a new post-quantum key.
	emittedRaw, err := os.ReadFile(rotFile)
	require.NoError(t, err)
	newPub, byPrincipal, err := verifyRotationRequest(string(emittedRaw), origAC, time.Now())
	require.NoError(t, err)
	require.True(t, byPrincipal)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(newPub))
}

func Test_PQ2AuditRegressions(t *testing.T) {
	t.Run("subject_ratchet_force_and_rotated_edit_draft", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "ed25519", "--sys")
		require.NoError(t, err)
		reloadTestStore(t, ts, "O")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_old")
		require.NoError(t, err)

		origAC, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		origSub := origAC.Subject
		oldAccKP, err := ts.KeyStore.GetKeyPair(origSub)
		require.NoError(t, err)

		// Rotate operator to ML-DSA-44 keeping O_old in signing_keys (account A still has Issuer == O_old!).
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--convert-to-signing-key")
		require.NoError(t, err)

		// Regression (Jeff P2): `reissue account` MUST auto-select PQ O_new even though A.Issuer is classical O_old!
		// Also warns that u_old will be invalidated when --keep-previous-signing-key is omitted (Vadim P2 #8).
		reOut, err := ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44")
		require.NoError(t, err)
		require.Contains(t, reOut.Err+reOut.Out, "will fail authentication")

		ac1, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Equal(t, origSub, ac1.Subject)
		p1ID := ac1.PrincipalID()
		require.NotEqual(t, origSub, p1ID)

		// Classical self-signed draft with SAME Subject but DIFFERENT display name
		// MUST be rejected by `import account` (duplicate display name guard).
		spoofAC := jwt.NewAccountClaims(origSub)
		spoofAC.Name = "A_SPOOFED_NAME"
		spoofTok, err := spoofAC.Encode(oldAccKP)
		require.NoError(t, err)
		spoofFile := filepath.Join(ts.Dir, "spoof.jwt")
		require.NoError(t, os.WriteFile(spoofFile, []byte(spoofTok), 0600))
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", spoofFile)
		require.Error(t, err)

		// Regression (Jeff P1 #2 / Vadim P1 #2): attacker decoupled-principal draft MUST be rejected EVEN WITH --force!
		attackerKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		attackerPub, _ := attackerKP.PublicKey()
		atkAC := jwt.NewAccountClaims(origSub)
		atkAC.Name = "A"
		atkAC.PublicKey = attackerPub
		atkTok, err := atkAC.Encode(attackerKP)
		require.NoError(t, err)
		atkFile := filepath.Join(ts.Dir, "attacker.jwt")
		require.NoError(t, os.WriteFile(atkFile, []byte(atkTok), 0600))
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", atkFile, "--overwrite", "--force")
		require.Error(t, err)
		// And --issuer-key MUST reject an account key!
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", atkFile, "--overwrite", "--force", "--issuer-key", attackerPub)
		require.Error(t, err)

		// Regression (Vadim P2 #5): rotated account can still submit an edit draft signed by current principal P1.
		p1KP, err := ts.KeyStore.GetKeyPair(p1ID)
		require.NoError(t, err)
		draftAC := jwt.NewAccountClaims(origSub)
		draftAC.Name = "A"
		draftAC.PublicKey = ac1.PublicKey
		draftAC.Tags.Add("edited-by-p1")
		draftTok, err := draftAC.Encode(p1KP)
		require.NoError(t, err)
		draftFile := filepath.Join(ts.Dir, "draft_p1.jwt")
		require.NoError(t, os.WriteFile(draftFile, []byte(draftTok), 0600))
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", draftFile, "--overwrite")
		require.NoError(t, err)
		acAfterDraft, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Contains(t, acAfterDraft.Tags, "edited-by-p1")
		require.Equal(t, p1ID, acAfterDraft.PrincipalID())

		// Regression (Jeff P2): NKeyConfigBuilder MUST NOT emit retired u_old user!
		opRaw, err := ts.Store.ReadRawOperatorClaim()
		require.NoError(t, err)
		accRaw, err := ts.Store.ReadRawAccountClaim("A")
		require.NoError(t, err)
		uOldRaw, err := ts.Store.ReadRawUserClaim("A", "u_old")
		require.NoError(t, err)
		uOldClaim, err := ts.Store.ReadUserClaim("A", "u_old")
		require.NoError(t, err)
		nk := NewNKeyConfigBuilder()
		require.NoError(t, nk.Add(opRaw))
		require.NoError(t, nk.Add(accRaw))
		require.NoError(t, nk.Add(uOldRaw))
		nkCfg, err := nk.Generate()
		require.NoError(t, err)
		require.NotContains(t, string(nkCfg), uOldClaim.Subject)

		// Regression (Sanjay P0 #1): after Ed25519->PQ operator rotation with retained O_old,
		// `edit account --sk generate --alg mldsa44` auto-selects PQ O_new instead of classical O_old!
		_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate", "--alg", "mldsa44")
		require.NoError(t, err)
		acEdited, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(acEdited.Issuer))

		// Regression (Sanjay P2 #11): NKeyConfigBuilder handles [Operator, User, Account] ordering!
		nkOrder := NewNKeyConfigBuilder()
		require.NoError(t, nkOrder.Add(opRaw))
		require.NoError(t, nkOrder.Add(uOldRaw))
		require.NoError(t, nkOrder.Add(accRaw))
		_, err = nkOrder.Generate()
		require.NoError(t, err)

		// Regression (Jeff P2): delete account --force --rm-nkey removes rotated P1 from keystore!
		require.True(t, ts.KeyStore.HasPrivateKey(p1ID))
		_, err = ExecuteCmd(createDeleteAccountCmd(), "--name", "A", "--force", "--rm-nkey")
		require.NoError(t, err)
		require.False(t, ts.KeyStore.HasPrivateKey(p1ID))
	})

	t.Run("strict_pq_operator_edit_and_reissue_hardening", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--alg", "mldsa44")
		require.NoError(t, err)
		reloadTestStore(t, ts, "OP")
		_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditOperatorCmd(), "--require-signing-keys")
		require.NoError(t, err)

		// Regression (Jeff P1 #8): editing a strict PQ operator (e.g., removing a signing key)
		// MUST keep the operator JWT self-signed by O_root so nats-server's DecodeOperatorClaims succeeds!
		op, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.Len(t, op.SigningKeys, 2)
		sk0ID := store.CanonicalKeyID(op.SigningKeys[0])
		sk1Seed, err := ts.KeyStore.GetSeed(op.SigningKeys[1])
		require.NoError(t, err)

		_, err = ExecuteCmd(createEditOperatorCmd(), "--rm-sk", sk0ID)
		require.NoError(t, err)
		opRaw, err := ts.Store.ReadRawOperatorClaim()
		require.NoError(t, err)
		decodedOp, err := jwt.DecodeOperatorClaims(strings.TrimSpace(string(opRaw)))
		require.NoError(t, err)
		require.True(t, decodedOp.IsSelfSigned())
		require.Len(t, decodedOp.SigningKeys, 1)

		// Regression (Jeff P1 #6 / Vadim P1 #4): --force MUST NOT allow PQ->Ed25519 downgrade or SK promotion!
		downOut, err := ExecuteCmd(createReIssueOperatorCmd(), "--force", "--alg", "ed25519")
		require.Error(t, err)
		require.Contains(t, downOut.Err+downOut.Out, "cannot downgrade post-quantum operator")

		promCmd := createReIssueOperatorCmd()
		HoistRootFlags(promCmd)
		promOut, err := ExecuteCmd(promCmd, "--force", "-K", sk1Seed)
		require.Error(t, err)
		require.Contains(t, promOut.Err+promOut.Out, "already registered as a subordinate signing key")

		// Regression (Jeff P1 #10): seed redaction when wrong key type is supplied to --old-key!
		accKP, err := nkeys.CreateAccount()
		require.NoError(t, err)
		accSeed, err := accKP.Seed()
		require.NoError(t, err)
		badKeyOut, err := ExecuteCmd(createReIssueOperatorCmd(), "--old-key", string(accSeed))
		require.Error(t, err)
		require.NotContains(t, badKeyOut.Err+badKeyOut.Out+err.Error(), string(accSeed))

		// Regression (Sanjay P0 #2): `reissue operator -K <new_root_seed>` under StrictSigningKeyUsage
		// MUST re-sign accounts with an operator signing key, NOT the incoming root key!
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "STRICTACC")
		require.NoError(t, err)
		newRootKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		newRootSeed, err := newRootKP.Seed()
		require.NoError(t, err)
		reStrictCmd := createReIssueOperatorCmd()
		HoistRootFlags(reStrictCmd)
		_, err = ExecuteCmd(reStrictCmd, "-K", string(newRootSeed))
		require.NoError(t, err)
		opAfterStrict, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		strictAcc, err := ts.Store.ReadAccountClaim("STRICTACC")
		require.NoError(t, err)
		require.True(t, opAfterStrict.DidSign(strictAcc))
		require.NotEqual(t, opAfterStrict.Subject, strictAcc.Issuer)
	})
}

func Test_PQ2PerAccountStrictSigningKeys(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")

	ts.AddAccount(t, "A")
	_, err = ExecuteCmd(createAddExportCmd(), "--account", "A", "--subject", "sec.>", "--private")
	require.NoError(t, err)

	// Enabling --require-signing-keys without any signing keys fails.
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--require-signing-keys")
	require.Error(t, err)
	require.Contains(t, err.Error(), "at least one signing key")

	// Add user signed by principal key first -> enabling --require-signing-keys fails until user is re-issued.
	ts.AddUser(t, "A", "u_root")
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--require-signing-keys")
	require.Error(t, err)
	require.Contains(t, err.Error(), "needs to be issued with a signing key first")

	// Re-sign u_root with the account signing key, then enable --require-signing-keys.
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	var skID string
	for k := range ac.SigningKeys {
		skID = store.CanonicalKeyID(k)
	}
	require.NotEmpty(t, skID)

	editCmd := createEditUserCmd()
	HoistRootFlags(editCmd)
	_, err = ExecuteCmd(editCmd, "--account", "A", "--name", "u_root", "--tag", "resigned", "-K", skID)
	require.NoError(t, err)

	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--require-signing-keys")
	require.NoError(t, err)

	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.True(t, ac.StrictSigningKeyUsage)

	descAcc, err := ExecuteCmd(createDescribeAccountCmd(), "--name", "A")
	require.NoError(t, err)
	require.Contains(t, descAcc.Out, "Require Signing Keys")

	// Adding a new user automatically selects the signing key (no account principal key warning!).
	addOut, err := ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_strict")
	require.NoError(t, err)
	require.NotContains(t, addOut.Err+addOut.Out, "account principal key")

	uStrict, err := ts.Store.ReadUserClaim("A", "u_strict")
	require.NoError(t, err)
	require.Equal(t, skID, uStrict.Issuer)
	require.Equal(t, ac.Subject, uStrict.IssuerAccount)

	// Explicitly forcing the account principal key (-K) MUST be rejected under Account.StrictSigningKeyUsage!
	addUserCmd := CreateAddUserCmd()
	HoistRootFlags(addUserCmd)
	_, err = ExecuteCmd(addUserCmd, "--account", "A", "--name", "u_bad", "-K", ac.PrincipalID())
	require.Error(t, err)
	require.Contains(t, err.Error(), "requires users to be signed with a signing key")

	// Generate activation also rejects principal key (-K) and scoped signing keys!
	targetKP, err := nkeys.CreateAccount()
	require.NoError(t, err)
	targetID, _ := targetKP.ID()

	actCmd := createGenerateActivationCmd()
	HoistRootFlags(actCmd)
	_, err = ExecuteCmd(actCmd, "--account", "A", "--subject", "sec.a", "--target-account", targetID, "-K", ac.PrincipalID())
	require.Error(t, err)
	require.Contains(t, err.Error(), "requires activation tokens to be signed with a signing key")

	// Add a scoped signing key and verify activation rejects it.
	_, err = ExecuteCmd(createEditSkopedSkCmd(), "--account", "A", "--sk", "generate", "--role", "app", "--allow-pub", "foo")
	require.NoError(t, err)
	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	var scopedID string
	for k, sc := range ac.SigningKeys {
		if sc != nil {
			scopedID = store.CanonicalKeyID(k)
		}
	}
	require.NotEmpty(t, scopedID)

	actCmd2 := createGenerateActivationCmd()
	HoistRootFlags(actCmd2)
	_, err = ExecuteCmd(actCmd2, "--account", "A", "--subject", "sec.a", "--target-account", targetID, "-K", scopedID)
	require.Error(t, err)
	require.Contains(t, err.Error(), "scoped signing key")

	// Generate activation with unscoped signing key succeeds!
	actCmd3 := createGenerateActivationCmd()
	HoistRootFlags(actCmd3)
	_, err = ExecuteCmd(actCmd3, "--account", "A", "--subject", "sec.a", "--target-account", targetID, "-K", skID)
	require.NoError(t, err)

	// Account rotation with --keep-previous-signing-key MUST be rejected under Account.StrictSigningKeyUsage!
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa65", "--keep-previous-signing-key")
	require.Error(t, err)
	require.Contains(t, err.Error(), "strict signing key usage")

	// Account rotation WITHOUT --keep-previous-signing-key succeeds under Account.StrictSigningKeyUsage!
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa65")
	require.NoError(t, err)
	acAfter, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.True(t, acAfter.StrictSigningKeyUsage)
	require.Equal(t, ac.Subject, acAfter.Subject)
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(acAfter.PublicKey))

	// `nsc validate` passes cleanly, and flags a forged principal-signed user when account is in strict mode.
	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)

	// Write a raw user JWT signed directly by the rotated principal key to verify `nsc validate` catches it.
	pKP, err := ts.KeyStore.GetKeyPair(acAfter.PrincipalID())
	require.NoError(t, err)
	badUKP, err := nkeys.CreateUser()
	require.NoError(t, err)
	badUPub, _ := badUKP.PublicKey()
	badUC := jwt.NewUserClaims(badUPub)
	badUC.Name = "u_forged_root"
	badUC.IssuerAccount = acAfter.Subject
	badUTok, err := badUC.Encode(pKP)
	require.NoError(t, err)
	require.NoError(t, ts.Store.Write([]byte(badUTok), store.Accounts, "A", store.Users, store.JwtName("u_forged_root")))

	valOut, err := ExecuteCmd(createValidateCommand(), "--account", "A")
	require.Error(t, err)
	require.Contains(t, valOut.Out, "account is in strict mode")
}

func Test_PQ2ValidateFileAndAlgorithms(t *testing.T) {
	// Exercise all algorithm parsing helpers in cmd/alg.go.
	algCases := map[string]nkeys.Alg{
		"ed25519":         nkeys.AlgEd25519,
		"mldsa44":         nkeys.AlgMLDSA44,
		"ml-dsa-44":       nkeys.AlgMLDSA44,
		"mldsa65":         nkeys.AlgMLDSA65,
		"ml-dsa-65":       nkeys.AlgMLDSA65,
		"mldsa87":         nkeys.AlgMLDSA87,
		"ml-dsa-87":       nkeys.AlgMLDSA87,
		"x25519":          nkeys.AlgX25519,
		"xwing":           nkeys.AlgXWingMLDSA44,
		"x-wing":          nkeys.AlgXWingMLDSA44,
		"xwing-ml-dsa-44": nkeys.AlgXWingMLDSA44,
	}
	for in, want := range algCases {
		got, err := parseKeyAlg(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}
	_, err := parseKeyAlg("bogus")
	require.Error(t, err)

	got, err := parseSigningAlg("", nkeys.AlgUnknown)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, got)
	got, err = parseSigningAlg("", nkeys.AlgMLDSA65)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA65, got)
	_, err = parseSigningAlg("xwing", nkeys.AlgMLDSA44)
	require.Error(t, err)
	_, err = parseSigningAlg("bogus", nkeys.AlgMLDSA44)
	require.Error(t, err)

	got, err = parseCurveAlg("", nkeys.AlgUnknown)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgXWingMLDSA44, got)
	got, err = parseCurveAlg("", nkeys.AlgX25519)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgX25519, got)
	got, err = parseCurveAlg("x25519", nkeys.AlgXWingMLDSA44)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgX25519, got)
	got, err = parseCurveAlg("xwing", nkeys.AlgX25519)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgXWingMLDSA44, got)
	_, err = parseCurveAlg("mldsa44", nkeys.AlgXWingMLDSA44)
	require.Error(t, err)
	_, err = parseCurveAlg("bogus", nkeys.AlgXWingMLDSA44)
	require.Error(t, err)

	got, err = parseAlgForPrefix(nkeys.PrefixByteCurve, "xwing", nkeys.AlgUnknown)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgXWingMLDSA44, got)
	got, err = parseAlgForPrefix(nkeys.PrefixByteAccount, "mldsa65", nkeys.AlgUnknown)
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA65, got)

	require.Equal(t, nkeys.AlgX25519, curveAlgForSigningAlg(nkeys.AlgEd25519))
	require.Equal(t, nkeys.AlgXWingMLDSA44, curveAlgForSigningAlg(nkeys.AlgMLDSA44))
	require.Equal(t, nkeys.AlgMLDSA44, signingAlgFromKey("not-a-key"))

	kpCurve, err := createPairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgX25519, "test-curve")
	if fips.Enforced() {
		require.Error(t, err)
	} else {
		require.NoError(t, err)
		kpCurve.Wipe()
	}
	kpXWing, err := createPairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44, "test-xwing")
	require.NoError(t, err)
	kpXWing.Wipe()

	// Exercise `nsc validate -f <pack-file>` (validateFile) across operator, multiple accounts,
	// strict-mode signing key violations, pipe-delimited pack lines, summary aggregation, and errors.
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44", "--generate-signing-key")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(createEditOperatorCmd(), "--require-signing-keys")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A1", "--alg", "mldsa44")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A1", "--sk", "generate")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A2", "--alg", "mldsa44")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A2", "--sk", "generate")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A1", "--name", "u1")
	require.NoError(t, err)

	opRaw, err := ts.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	opClaim, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	a1Raw, err := ts.Store.ReadRawAccountClaim("A1")
	require.NoError(t, err)
	a1Claim, err := ts.Store.ReadAccountClaim("A1")
	require.NoError(t, err)
	a2Raw, err := ts.Store.ReadRawAccountClaim("A2")
	require.NoError(t, err)
	u1Raw, err := ts.Store.ReadRawUserClaim("A1", "u1")
	require.NoError(t, err)

	// Forge a root-signed account (violates operator strict signing key usage) and a root-signed user.
	opRootKP, err := ts.KeyStore.GetKeyPair(opClaim.Subject)
	require.NoError(t, err)
	a1RootSigned, err := a1Claim.Encode(opRootKP)
	require.NoError(t, err)

	a1RootKP, err := ts.KeyStore.GetKeyPair(a1Claim.Subject)
	require.NoError(t, err)
	badUKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	badUPub, _ := badUKP.PublicKey()
	badUC := jwt.NewUserClaims(badUPub)
	badUC.Name = "u_root"
	badUC.IssuerAccount = a1Claim.Subject
	badUTok, err := badUC.Encode(a1RootKP)
	require.NoError(t, err)

	// Also build an expired account to ensure summary aggregation exercises >1 issue count.
	a2Claim, err := ts.Store.ReadAccountClaim("A2")
	require.NoError(t, err)
	opSKID := opClaim.SigningKeys[0]
	opSKKP, err := ts.KeyStore.GetKeyPair(opSKID)
	require.NoError(t, err)
	a2Claim.Expires = time.Now().Add(-time.Hour).Unix()
	a2Expired, err := a2Claim.Encode(opSKKP)
	require.NoError(t, err)

	packFile := filepath.Join(ts.Dir, "pack.jwt")
	packContent := strings.Join([]string{
		"",
		strings.TrimSpace(string(u1Raw)),
		"OP|" + strings.TrimSpace(string(opRaw)),
		a1Claim.Subject + "|" + strings.TrimSpace(string(a1Raw)),
		a1Claim.Subject + "|" + a1RootSigned,
		a2Claim.Subject + "|" + strings.TrimSpace(string(a2Raw)),
		a2Claim.Subject + "|" + a2Expired,
		badUTok,
	}, "\n")
	require.NoError(t, os.WriteFile(packFile, []byte(packContent), 0600))

	valOut, err := ExecuteCmd(createValidateCommand(), "--file", packFile)
	require.Error(t, err)
	require.Contains(t, valOut.Out, "summary of all accounts")
	require.Contains(t, valOut.Out, "not issued by an authorized operator key")
	require.Contains(t, valOut.Out, "not issued by an authorized account signing key")

	// Missing file and invalid token file return errors cleanly.
	_, err = ExecuteCmd(createValidateCommand(), "--file", filepath.Join(ts.Dir, "nonexistent.jwt"))
	require.Error(t, err)
	badFile := filepath.Join(ts.Dir, "bad.jwt")
	require.NoError(t, os.WriteFile(badFile, []byte("not-a-jwt\n"), 0600))
	_, err = ExecuteCmd(createValidateCommand(), "--file", badFile)
	require.Error(t, err)
}

func Test_PQ2ReissueOperatorAndAccountEdgeCases(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "ed25519", "--generate-signing-key")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u1")
	require.NoError(t, err)

	op0, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	op0Seed, err := ts.KeyStore.GetSeed(op0.Subject)
	require.NoError(t, err)
	wrongOpKP, err := nkeys.CreateOperator()
	require.NoError(t, err)
	wrongOpSeed, _ := wrongOpKP.Seed()

	// Invalid --old-key and mismatched --old-key on reissue operator.
	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--old-key", "not-a-valid-key")
	require.Error(t, err)
	out, err := ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--old-key", string(wrongOpSeed))
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err+err.Error(), "does not match current operator")

	// Conflicting --private-key cases: same key, existing signing key, wrong key type, unresolvable key.
	reCmd := createReIssueOperatorCmd()
	HoistRootFlags(reCmd)
	out, err = ExecuteCmd(reCmd, "-K", op0Seed)
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err+err.Error(), "matches current operator")

	opSKSeed, err := ts.KeyStore.GetSeed(op0.SigningKeys[0])
	require.NoError(t, err)
	reCmd2 := createReIssueOperatorCmd()
	HoistRootFlags(reCmd2)
	out, err = ExecuteCmd(reCmd2, "-K", opSKSeed)
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err+err.Error(), "subordinate signing key")

	accKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	require.NoError(t, err)
	accSeed, _ := accKP.Seed()
	reCmd3 := createReIssueOperatorCmd()
	HoistRootFlags(reCmd3)
	out, err = ExecuteCmd(reCmd3, "-K", string(accSeed))
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err+err.Error(), "not a valid operator seed")

	reCmd4 := createReIssueOperatorCmd()
	HoistRootFlags(reCmd4)
	_, err = ExecuteCmd(reCmd4, "-K", "not-a-seed-or-file")
	require.Error(t, err)

	// Reissue operator using explicit --old-key seed and --convert-to-signing-key=false (re-signs accounts!).
	newOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	newOpSeed, _ := newOpKP.Seed()
	reCmd5 := createReIssueOperatorCmd()
	HoistRootFlags(reCmd5)
	_, err = ExecuteCmd(reCmd5, "--old-key", op0Seed, "-K", string(newOpSeed), "--convert-to-signing-key=false")
	require.NoError(t, err)

	// Reissue account validation edge cases.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--account", "B", "--alg", "mldsa44")
	require.Error(t, err)
	require.Contains(t, err.Error(), "conflicting account flags")

	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.Error(t, err)
	require.Contains(t, err.Error(), "post-quantum algorithm")

	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "bogus")
	require.Error(t, err)

	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44", "--old-key", string(accSeed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match active principal key")

	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--new-key", string(accSeed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "must be post-quantum")

	// Add a PQ account signing key and try to promote it as --new-key.
	acSKKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	acSKPub, _ := acSKKP.PublicKey()
	acSKSeedBytes, _ := acSKKP.Seed()
	_, err = ts.KeyStore.Store(acSKKP)
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", acSKPub)
	require.NoError(t, err)
	acA, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--new-key", string(acSKSeedBytes))
	require.Error(t, err)
	require.Contains(t, err.Error(), "already registered in account signing_keys")

	// Rotate account with explicit --old-key, --new-key, and --keep-previous-signing-key=false (triggers stranded-user warning).
	aOldSeed, err := ts.KeyStore.GetSeed(acA.PrincipalID())
	require.NoError(t, err)
	aNewKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	require.NoError(t, err)
	aNewSeed, _ := aNewKP.Seed()
	rotAccOut, err := ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--old-key", aOldSeed, "--new-key", string(aNewSeed), "--keep-previous-signing-key=false")
	require.NoError(t, err)
	require.Contains(t, rotAccOut.Out+rotAccOut.Err, "will fail authentication until re-issued")
	require.Contains(t, rotAccOut.Out+rotAccOut.Err, "`nsc edit account -n A --sk "+acA.PrincipalPublicKey()+"`")

	// Passing the same key as --new-key fails.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--new-key", string(aNewSeed))
	require.Error(t, err)
	require.Contains(t, err.Error(), "matches current principal key")
}

func Test_PQ2ImportAccountPullAndNKeyBuilderEdgeCases(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "mldsa44")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "B", "--alg", "mldsa44")
	require.NoError(t, err)

	// 1. import account edge cases: operator rotation JWT rejected, unknown account subject rejected,
	//    --issuer-key errors, name collision with different subject.
	// Foreign PQ operator account import with --issuer-key validation paths.
	fOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	fOpPub, _ := fOpKP.PublicKey()
	fAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	fAccPub, _ := fAccKP.PublicKey()
	fAC := jwt.NewAccountClaims(fAccPub)
	fAC.Name = "A" // name collision with existing A (different Subject)
	fTok, err := fAC.Encode(fOpKP)
	require.NoError(t, err)
	fFile := filepath.Join(ts.Dir, "foreign_a.jwt")
	require.NoError(t, os.WriteFile(fFile, []byte(fTok), 0600))

	// Without --issuer-key -> ErrIssuerKeyRequired hint.
	out, err := ExecuteCmd(createImportAccountCmd(), "--file", fFile)
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err+err.Error(), "--issuer-key")

	// With non-operator --issuer-key -> rejected.
	out, err = ExecuteCmd(createImportAccountCmd(), "--file", fFile, "--issuer-key", fAccPub)
	require.Error(t, err)
	require.Contains(t, out.Out+out.Err+err.Error(), "valid operator key")

	// With unresolvable --issuer-key -> rejected.
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", fFile, "--issuer-key", "not-a-key")
	require.Error(t, err)

	// With valid --issuer-key but name collision with different Subject -> rejected.
	out, err = ExecuteCmd(createImportAccountCmd(), "--file", fFile, "--issuer-key", fOpPub, "--overwrite", "--force")
	require.Error(t, err)
	require.Contains(t, out.Err+out.Out, "name collision only")

	// With distinct name + --issuer-key + --force -> succeeds!
	fAC.Name = "FOREIGN"
	fTok2, err := fAC.Encode(fOpKP)
	require.NoError(t, err)
	fFile2 := filepath.Join(ts.Dir, "foreign_ok.jwt")
	require.NoError(t, os.WriteFile(fFile2, []byte(fTok2), 0600))
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", fFile2, "--issuer-key", fOpPub, "--force")
	require.NoError(t, err)

	// 2. PullParams.maybeStoreJWT edge cases (subject/type/operator-signer guards).
	ctx, err := NewActx(createPullCmd(), nil)
	require.NoError(t, err)
	var pp PullParams
	acA, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	acB, err := ts.Store.ReadAccountClaim("B")
	require.NoError(t, err)
	aRaw, err := ts.Store.ReadRawAccountClaim("A")
	require.NoError(t, err)
	opRaw, err := ts.Store.ReadRawOperatorClaim()
	require.NoError(t, err)

	checkPullErr := func(tok string, expected jwt.Claims, packSubj string, wantSubstr string) {
		t.Helper()
		sub := store.NewReport(store.OK, "pull")
		pp.maybeStoreJWT(ctx, sub, tok, expected, packSubj)
		require.False(t, sub.OK(), "expected error containing %q", wantSubstr)
		require.Contains(t, sub.Message(), wantSubstr)
	}
	opClaim, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	opKP, err := ts.KeyStore.GetKeyPair(opClaim.Subject)
	require.NoError(t, err)
	opNextKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	opNextPub, _ := opNextKP.PublicKey()
	opNext := jwt.NewOperatorClaims(opNextPub)
	opNext.Name = "O"
	opNextTok, err := opNext.Encode(opNextKP)
	require.NoError(t, err)

	checkPullErr("garbage", nil, "", "error decoding remote token")
	checkPullErr(strings.TrimSpace(string(opRaw)), nil, "SOME_SUBJ", "unexpected operator claim in account pack")
	checkPullErr(strings.TrimSpace(string(opRaw)), acA, "", "expected account claim but received operator claim")
	checkPullErr(opNextTok, opClaim, "", "does not match local operator")
	checkPullErr(strings.TrimSpace(string(aRaw)), opClaim, "", "expected operator claim but received account claim")
	checkPullErr(strings.TrimSpace(string(aRaw)), acB, "", "does not match requested account")
	checkPullErr(strings.TrimSpace(string(aRaw)), nil, acB.Subject, "does not match key")
	selfSignedATok, err := acA.Encode(func() nkeys.KeyPair {
		kp, kerr := ts.KeyStore.GetKeyPair(acA.PrincipalID())
		require.NoError(t, kerr)
		return kp
	}())
	require.NoError(t, err)
	checkPullErr(selfSignedATok, nil, "", "not signed by local operator")

	// 3. NKeyConfigBuilder edge cases: revoked user skipped, strict account rejects root-signed user,
	//    private export activation with scoped vs valid unscoped key.
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	acA, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	skID := acA.SigningKeys.Keys()[0]

	uRevCmd := CreateAddUserCmd()
	HoistRootFlags(uRevCmd)
	_, err = ExecuteCmd(uRevCmd, "--account", "A", "--name", "u_rev", "-K", skID)
	require.NoError(t, err)
	_, err = ExecuteCmd(createRevokeUserCmd(), "--account", "A", "--name", "u_rev")
	require.NoError(t, err)
	_, err = ExecuteCmd(createAddExportCmd(), "--account", "A", "--subject", "priv.>", "--private")
	require.NoError(t, err)
	actCmd := createGenerateActivationCmd()
	HoistRootFlags(actCmd)
	actOut, err := ExecuteCmd(actCmd, "--account", "A", "--subject", "priv.>", "--target-account", acB.Subject, "-K", skID)
	require.NoError(t, err)
	actFile := filepath.Join(ts.Dir, "act.jwt")
	require.NoError(t, os.WriteFile(actFile, []byte(actOut.Out), 0600))
	_, err = ExecuteCmd(createAddImportCmd(), "--account", "B", "--token", actFile)
	require.NoError(t, err)

	// Enable strict mode on A, then write an account-root-signed user directly so NKeyConfigBuilder rejects it cleanly.
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--require-signing-keys")
	require.NoError(t, err)
	aRootKP, err := ts.KeyStore.GetKeyPair(acA.PrincipalID())
	require.NoError(t, err)
	uRootKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	uRootPub, _ := uRootKP.PublicKey()
	uRootC := jwt.NewUserClaims(uRootPub)
	uRootC.Name = "u_root"
	uRootC.IssuerAccount = acA.Subject
	uRootTok, err := uRootC.Encode(aRootKP)
	require.NoError(t, err)
	require.NoError(t, ts.Store.Write([]byte(uRootTok), store.Accounts, "A", store.Users, store.JwtName("u_root")))

	genOut, err := ExecuteCmd(createServerConfigCmd(), "--nkey")
	require.NoError(t, err)
	require.Contains(t, genOut.Out, "accounts:")
	require.NotContains(t, genOut.Out, "u_rev")
	require.NotContains(t, genOut.Out, "u_root")

	// 4. Describe account with verified local PQ activation, unverified foreign PQ activation, and invalid token.
	extAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	extAccID, _ := extAccKP.ID()
	extAct := jwt.NewActivationClaims(acB.Subject)
	extAct.Name = "ext_act"
	extAct.ImportSubject = "ext.>"
	extAct.ImportType = jwt.Stream
	extActTok, err := extAct.Encode(extAccKP)
	require.NoError(t, err)
	extActFile := filepath.Join(ts.Dir, "ext_act.jwt")
	require.NoError(t, os.WriteFile(extActFile, []byte(extActTok), 0600))
	impOut, err := ExecuteCmd(createAddImportCmd(), "--account", "B", "--token", extActFile)
	require.NoError(t, err)
	require.Contains(t, impOut.Out+impOut.Err, "not verified locally")

	// Also add a corrupt activation token directly into B's import to cover describer decode error path.
	acBUpdated, err := ts.Store.ReadAccountClaim("B")
	require.NoError(t, err)
	acBUpdated.Imports.Add(&jwt.Import{
		Name:    "corrupt_imp",
		Subject: "corrupt.>",
		Account: extAccID,
		Token:   "not-a-jwt",
		Type:    jwt.Stream,
	})
	acBUpdatedTok, err := acBUpdated.Encode(opKP)
	require.NoError(t, err)
	require.NoError(t, ts.Store.StoreRaw([]byte(acBUpdatedTok)))

	descB, err := ExecuteCmd(createDescribeAccountCmd(), "--name", "B")
	require.NoError(t, err)
	require.Contains(t, descB.Out, "(unverified)")
	require.Contains(t, descB.Out, "error decoding")

	// 5. Migrate a foreign PQ account with --issuer-key (plus missing/invalid --issuer-key error paths).
	fMigAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(fMigAccKP)
	require.NoError(t, err)
	fMigPub, _ := fMigAccKP.PublicKey()
	fMigAC := jwt.NewAccountClaims(fMigPub)
	fMigAC.Name = "MIG_PQ"
	fMigTok, err := fMigAC.Encode(fOpKP)
	require.NoError(t, err)
	fMigFile := filepath.Join(ts.Dir, "mig_pq.jwt")
	require.NoError(t, os.WriteFile(fMigFile, []byte(fMigTok), 0600))

	migErrOut, err := ExecuteCmd(createMigrateCmd(), "--url", fMigFile)
	require.Error(t, err)
	require.Contains(t, migErrOut.Out+migErrOut.Err, "--issuer-key")

	_, err = ExecuteCmd(createMigrateCmd(), "--url", fMigFile, "--issuer-key", "not-a-key")
	require.Error(t, err)

	_, err = ExecuteCmd(createMigrateCmd(), "--url", fMigFile, "--issuer-key", fOpPub)
	require.NoError(t, err)
	require.True(t, ts.Store.HasAccount("MIG_PQ"))

	// Migrate between two local PQ operators (triggers cross-operator store lookup in decodeAccountForMigrate).
	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "O2", "--alg", "mldsa44")
	require.NoError(t, err)
	ts.SwitchOperator(t, "O2")
	aExportFile := filepath.Join(ts.Dir, "a_from_o.jwt")
	require.NoError(t, os.WriteFile(aExportFile, aRaw, 0600))
	_, err = ExecuteCmd(createMigrateCmd(), "--url", aExportFile)
	require.NoError(t, err)
}

func Test_PQ2ReissueStrictJetStreamTiersAndFixHelpers(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// Create strict PQ operator with signing key, account A, and user u1.
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44", "--generate-signing-key")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(createEditOperatorCmd(), "--require-signing-keys")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "mldsa44")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	acA, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	skID := acA.SigningKeys.Keys()[0]
	addUCmd := CreateAddUserCmd()
	HoistRootFlags(addUCmd)
	_, err = ExecuteCmd(addUCmd, "--account", "A", "--name", "u1", "-K", skID)
	require.NoError(t, err)

	// Removing an account signing key in use warns about orphaned users.
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	rmOut, err := ExecuteCmd(createEditAccount(), "--name", "A", "--rm-sk", skID)
	require.NoError(t, err)
	require.Contains(t, rmOut.Out+rmOut.Err, "u1")

	// JetStream tiered limits enable/delete/error paths on PQ account.
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-js-tier", "1")
	require.Error(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--js-enable", "1")
	require.NoError(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--js-enable", "1")
	require.Error(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-js-tier", "2")
	require.Error(t, err)
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--rm-js-tier", "1")
	require.NoError(t, err)

	// Reissue operator: reject -o pointing at the store's operator JWT file.
	storeOpPath := ts.Store.Resolve(store.JwtName(ts.Store.GetName()))
	aliasOut, err := ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa65", "-o", storeOpPath)
	require.Error(t, err)
	require.Contains(t, aliasOut.Out+aliasOut.Err, "cannot overwrite the store's operator JWT file")

	// Reissue operator writing rotation JWT to stdout (-o --) using a seed file via -K.
	nextOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA65)
	require.NoError(t, err)
	nextOpSeed, _ := nextOpKP.Seed()
	seedFile := filepath.Join(ts.Dir, "next_op.nk")
	require.NoError(t, os.WriteFile(seedFile, nextOpSeed, 0600))
	reStdCmd := createReIssueOperatorCmd()
	HoistRootFlags(reStdCmd)
	stdOut, err := ExecuteCmd(reStdCmd, "-K", seedFile, "-o", "--")
	require.NoError(t, err)
	require.Contains(t, stdOut.Out, "eyJ")

	// Reissue strict operator with --convert-to-signing-key=false (uses existing PQ signing key).
	nextOpKP2, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA87)
	require.NoError(t, err)
	_, err = ts.KeyStore.Store(nextOpKP2)
	require.NoError(t, err)
	nextOpID2, _ := nextOpKP2.ID()
	reStrictCmd := createReIssueOperatorCmd()
	HoistRootFlags(reStrictCmd)
	_, err = ExecuteCmd(reStrictCmd, "-K", nextOpID2, "--convert-to-signing-key=false")
	require.NoError(t, err)

	// Exercise import account file validation errors (directory, wrong extension, missing file).
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", ts.Dir)
	require.Error(t, err)
	badExt := filepath.Join(ts.Dir, "acc.txt")
	require.NoError(t, os.WriteFile(badExt, []byte("hello"), 0600))
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", badExt)
	require.Error(t, err)
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", filepath.Join(ts.Dir, "does_not_exist.jwt"))
	require.Error(t, err)

	// Exercise FixCmd.ReadGenericJwt and addNKeyErr helpers directly.
	opRaw, err := ts.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	opTmp := filepath.Join(ts.Dir, "op_generic.jwt")
	require.NoError(t, os.WriteFile(opTmp, opRaw, 0600))
	var fc FixCmd
	gc, err := fc.ReadGenericJwt(opTmp)
	require.NoError(t, err)
	require.Equal(t, jwt.ClaimType(jwt.OperatorClaim), gc.ClaimType())
	_, err = fc.ReadGenericJwt(filepath.Join(ts.Dir, "missing.jwt"))
	require.Error(t, err)
	rep := store.NewReport(store.OK, "fix")
	addNKeyErr(rep, errCurveKeySkipped)
	require.True(t, rep.HasNoErrors())
	addNKeyErr(rep, os.ErrInvalid)
	require.False(t, rep.HasNoErrors())

	// Exercise PushCmdParams.validURL & SetDefaults error paths.
	var pushP PushCmdParams
	require.Error(t, pushP.validURL(""))
	require.Error(t, pushP.validURL("ftp://example.com"))
	require.NoError(t, pushP.validURL("nats://127.0.0.1:4222"))
	require.NoError(t, pushP.validURL("https://example.com"))
	_, err = ExecuteCmd(createPushCmd(), "--account", "A", "--all-accounts")
	require.Error(t, err)
	_, err = ExecuteCmd(createPushCmd(), "--account", "NO_SUCH_ACC")
	require.Error(t, err)

	// Exercise nsc generate config --mem-resolver and --nats-resolver --config-file with PQ operator & rotated account.
	memDir := filepath.Join(ts.Dir, "mem_cfg")
	_, err = ExecuteCmd(createServerConfigCmd(), "--mem-resolver", "--dir", memDir)
	require.NoError(t, err)
	natsDir := filepath.Join(ts.Dir, "nats_cfg")
	_, err = ExecuteCmd(createServerConfigCmd(), "--nats-resolver", "--dir", natsDir)
	require.Error(t, err)
	natsConf := filepath.Join(ts.Dir, "nats_cfg.conf")
	_, err = ExecuteCmd(createServerConfigCmd(), "--nats-resolver", "--config-file", natsConf)
	require.Error(t, err)
	_, err = ExecuteCmd(createServerConfigCmd(), "--nats-resolver", "--sys-account", "A", "--config-file", natsConf)
	require.NoError(t, err)

	// Exercise nsc load error paths (missing file, invalid JWT, non-operator JWT).
	_, err = ExecuteCmd(createLoadCmd(), "--profile", filepath.Join(ts.Dir, "no_such_profile.jwt"))
	require.Error(t, err)
	badLoadFile := filepath.Join(ts.Dir, "bad_load.jwt")
	require.NoError(t, os.WriteFile(badLoadFile, []byte("not-a-jwt"), 0600))
	_, err = ExecuteCmd(createLoadCmd(), "--profile", badLoadFile)
	require.Error(t, err)

	// Exercise nsc edit operator --rm-sk warning when removing a signing key that issued an account.
	opCur, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	acCur, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	if opCur.SigningKeys.Contains(acCur.Issuer) {
		_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
		require.NoError(t, err)
		rmOpOut, err := ExecuteCmd(createEditOperatorCmd(), "--rm-sk", acCur.Issuer)
		require.NoError(t, err)
		require.Contains(t, rmOpOut.Out+rmOpOut.Err, "A")
	}

	// Exercise nsc load --profile unknown operator (covers LoadParams.addOperator & RunE switch).
	_, err = ExecuteCmd(createLoadCmd(), "--profile", "nsc://unknown_pq_op?secret=SAA&user=alice")
	require.Error(t, err)

	// Exercise cmd/importaccount.go guards on rotated/decoupled PQ accounts:
	// 1) Duplicate display name for same Subject rejected.
	ts2 := NewEmptyStore(t)
	defer ts2.Done(t)
	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "OP2", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts2, "OP2")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "ACC", "--alg", "ed25519")
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "ACC", "--alg", "mldsa44")
	require.NoError(t, err)

	op2, err := ts2.Store.ReadOperatorClaim()
	require.NoError(t, err)
	op2KP, err := ts2.KeyStore.GetKeyPair(op2.Subject)
	require.NoError(t, err)
	accCur, err := ts2.Store.ReadAccountClaim("ACC")
	require.NoError(t, err)

	// Renamed duplicate subject -> refused.
	dupNameAC := *accCur
	dupNameAC.Name = "ACC_RENAMED"
	dupNameTok, err := dupNameAC.Encode(op2KP)
	require.NoError(t, err)
	dupNameFile := filepath.Join(ts2.Dir, "dup_name.jwt")
	require.NoError(t, os.WriteFile(dupNameFile, []byte(dupNameTok), 0600))
	outDup, err := ExecuteCmd(createImportAccountCmd(), "--file", dupNameFile, "--overwrite")
	require.Error(t, err)
	require.Contains(t, outDup.Out+outDup.Err, "refusing duplicate display name")

	// Account-signed draft trying to change principal key -> rejected even with --force.
	newPKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	require.NoError(t, err)
	newPPub, _ := newPKP.PublicKey()
	changePAC := *accCur
	changePAC.PublicKey = newPPub
	changePTok, err := changePAC.Encode(newPKP)
	require.NoError(t, err)
	changePFile := filepath.Join(ts2.Dir, "change_p.jwt")
	require.NoError(t, os.WriteFile(changePFile, []byte(changePTok), 0600))
	outChangeP, err := ExecuteCmd(createImportAccountCmd(), "--file", changePFile, "--overwrite", "--force")
	require.Error(t, err)
	require.Contains(t, outChangeP.Out+outChangeP.Err, "must be signed by the operator")

	// Brand-new account with decoupled principal key (not self-signed) -> rejected.
	origBrandKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	require.NoError(t, err)
	origBrandPub, _ := origBrandKP.PublicKey()
	decBrandAC := jwt.NewAccountClaims(origBrandPub)
	decBrandAC.Name = "BRAND_DEC"
	decBrandAC.PublicKey = newPPub
	decBrandTok, err := decBrandAC.Encode(newPKP)
	require.NoError(t, err)
	decBrandFile := filepath.Join(ts2.Dir, "brand_dec.jwt")
	require.NoError(t, os.WriteFile(decBrandFile, []byte(decBrandTok), 0600))
	outBrand, err := ExecuteCmd(createImportAccountCmd(), "--file", decBrandFile, "--force")
	require.Error(t, err)
	require.Contains(t, outBrand.Out+outBrand.Err, "decoupled principal key")

	// Valid unchanged-principal account-signed edit draft on rotated account -> succeeds!
	activePKP, err := ts2.KeyStore.GetKeyPair(accCur.PrincipalID())
	require.NoError(t, err)
	editDraftAC := *accCur
	editDraftAC.Tags.Add("draft-edit")
	editDraftTok, err := editDraftAC.Encode(activePKP)
	require.NoError(t, err)
	editDraftFile := filepath.Join(ts2.Dir, "edit_draft.jwt")
	require.NoError(t, os.WriteFile(editDraftFile, []byte(editDraftTok), 0600))
	_, err = ExecuteCmd(createImportAccountCmd(), "--file", editDraftFile, "--overwrite")
	require.NoError(t, err)

	// Reissue account with missing outgoing principal key in keystore and invalid --old-key / --new-key.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "ACC", "--old-key", "not-a-key")
	require.Error(t, err)
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "ACC", "--new-key", "not-a-key")
	require.Error(t, err)
	require.NoError(t, ts2.KeyStore.Remove(accCur.PrincipalID()))
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "ACC", "--alg", "mldsa65")
	require.Error(t, err)
	require.Contains(t, err.Error(), "not found in keystore")

	// Exercise `nsc validate` unverified PQ account + unverified PQ operator paths (validate.go).
	forOpKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	forAccTok, err := accCur.Encode(forOpKP)
	require.NoError(t, err)
	require.NoError(t, ts2.Store.Write([]byte(forAccTok), store.Accounts, "ACC", store.JwtName("ACC")))
	valUnvAcc, err := ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.Error(t, err)
	require.Contains(t, valUnvAcc.Out, "issuer public key not found")

	forOpTok, err := op2.Encode(forOpKP)
	require.NoError(t, err)
	require.NoError(t, ts2.Store.Write([]byte(forOpTok), store.JwtName("OP2")))
	valUnvOp, err := ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.Error(t, err)
	require.Contains(t, valUnvOp.Out, "operator JWT signature could not be verified")
}

func Test_PQ2EditAccountInteractive(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, ts, "O")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "mldsa44")
	require.NoError(t, err)

	// Interactive edit account covering PostInteractive + PostInteractiveTier + context tracing.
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
		true,  // require max bytes
		"0",   // valid from (start)
		"0",   // valid until (expiry)
		false, // add tags?
		"PQ account description",
		"https://example.com",
		true,         // enable context tracing?
		"trace.subj", // trace context subject
		"100",        // sampling rate
	}
	_, err = ExecuteInteractiveCmd(createEditAccount(), inputs)
	require.NoError(t, err)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, "PQ account description", ac.Description)
	require.Equal(t, "https://example.com", ac.InfoURL)
	require.Equal(t, int64(5), ac.Limits.Streams)
}

// jwt does not let a classical key sign a claim that has post-quantum keys.
// When a store has classical and post-quantum signers, a command with no -K
// must select a signer that can sign its claim.
func Test_PQ2SignerMatchesClaimAlgorithm(t *testing.T) {
	type step struct {
		name string
		run  func() error
	}
	runSteps := func(t *testing.T, steps []step) {
		t.Helper()
		for _, s := range steps {
			if err := s.run(); err != nil {
				t.Errorf("%s: %v", s.name, err)
			}
		}
	}
	exec := func(cmd *cobra.Command, args ...string) func() error {
		return func() error {
			_, err := ExecuteCmd(cmd, args...)
			return err
		}
	}

	// The usual migration: the old Ed25519 operator key stays as the first
	// signing key, and the post-quantum signing key comes after it.
	t.Run("operator_signs_account", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "ed25519")
		require.NoError(t, err)
		reloadTestStore(t, ts, "O")
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--convert-to-signing-key")
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditOperatorCmd(), "--require-signing-keys")
		require.NoError(t, err)

		op, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.True(t, op.StrictSigningKeyUsage)
		require.Len(t, op.SigningKeys, 2)
		require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(store.CanonicalKeyID(op.SigningKeys[0])))
		require.True(t, nkeys.Algorithm(store.CanonicalKeyID(op.SigningKeys[1])).IsPostQuantum())

		runSteps(t, []step{
			{"add account A", exec(CreateAddAccountCmd(), "--name", "A", "--alg", "mldsa44")},
			{"add account B", exec(CreateAddAccountCmd(), "--name", "B", "--alg", "mldsa44")},
			{"edit account sk", exec(createEditAccount(), "--name", "A", "--sk", "generate")},
			{"add user", exec(CreateAddUserCmd(), "--account", "A", "--name", "U")},
		})
		if t.Failed() {
			return
		}
		acB, err := ts.Store.ReadAccountClaim("B")
		require.NoError(t, err)
		uc, err := ts.Store.ReadUserClaim("A", "U")
		require.NoError(t, err)

		runSteps(t, []step{
			{"add export", exec(createAddExportCmd(), "--account", "A", "--subject", "pub.>")},
			{"add private export", exec(createAddExportCmd(), "--account", "A", "--subject", "priv.>", "--private")},
			{"edit export", exec(createEditExportCmd(), "--account", "A", "--subject", "pub.>", "--description", "d")},
			{"add mapping", exec(createAddMappingCmd(), "--account", "A", "--from", "a", "--to", "b")},
			{"delete mapping", exec(createDeleteMappingCmd(), "--account", "A", "--from", "a")},
			{"add import", exec(createAddImportCmd(), "--account", "B", "--src-account", "A", "--remote-subject", "pub.x")},
			{"delete import", exec(createDeleteImportCmd(), "--account", "B", "--subject", "pub.x")},
			{"revoke user", exec(createRevokeUserCmd(), "--account", "A", "--name", "U")},
			{"clear revoke user", exec(createClearRevokeUserCmd(), "--account", "A", "--name", "U")},
			{"revoke activation", exec(createRevokeActivationCmd(), "--account", "A", "--subject", "priv.>", "--target-account", acB.Subject)},
			{"list revoked activations", exec(createRevokeListActivationCmd(), "--account", "A", "--subject", "priv.>")},
			{"clear revoke activation", exec(createClearRevokeActivationCmd(), "--account", "A", "--subject", "priv.>", "--target-account", acB.Subject)},
			{"edit authorization", exec(createEditAuthorizationCallout(), "--account", "A", "--auth-user", uc.Subject)},
			{"delete export", exec(createDeleteExportCmd(), "--account", "A", "--subject", "priv.>")},
			{"delete user with revoke", exec(createDeleteUserCmd(), "--account", "A", "--name", "U", "--revoke")},
			{"rename account", exec(createRenameAccountCmd(), "B", "C", "--OK")},
		})

		// The post-quantum signing key signed each account.
		for _, name := range []string{"A", "C"} {
			ac, err := ts.Store.ReadAccountClaim(name)
			require.NoError(t, err)
			require.Equal(t, store.CanonicalKeyID(op.SigningKeys[1]), ac.Issuer, name)
		}

		runSteps(t, []step{
			{"delete account", exec(createDeleteAccountCmd(), "--name", "C", "--force")},
		})
	})

	// An account with an Ed25519 and a post-quantum signing key.
	t.Run("account_signs_user_and_activation", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)

		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "O", "--alg", "mldsa44")
		require.NoError(t, err)
		reloadTestStore(t, ts, "O")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "B", "--alg", "mldsa44")
		require.NoError(t, err)
		_, err = ExecuteCmd(createAddExportCmd(), "--account", "A", "--subject", "priv.>", "--private")
		require.NoError(t, err)
		// several classical keys, so that a wrong selection is likely
		for i := 0; i < 4; i++ {
			_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate", "--alg", "ed25519")
			require.NoError(t, err)
		}
		_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate", "--alg", "mldsa44")
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--require-signing-keys")
		require.NoError(t, err)
		acB, err := ts.Store.ReadAccountClaim("B")
		require.NoError(t, err)

		runSteps(t, []step{
			{"add user mldsa44", exec(CreateAddUserCmd(), "--account", "A", "--name", "UPQ", "--alg", "mldsa44")},
			{"add user ed25519", exec(CreateAddUserCmd(), "--account", "A", "--name", "UED", "--alg", "ed25519")},
			{"edit user mldsa44", exec(createEditUserCmd(), "--account", "A", "--name", "UPQ", "--tag", "x")},
			{"generate activation", exec(createGenerateActivationCmd(), "--account", "A", "--subject", "priv.x",
				"--target-account", acB.Subject, "--output-file", filepath.Join(ts.Dir, "act.jwt"))},
		})
	})
}

// useTestStore makes ts the active store again, after another test store was
// made with NewEmptyStore.
func useTestStore(t *testing.T, ts *TestStore, opName string) {
	t.Helper()
	ResetForTests()
	SetEnvOptions()
	_, err := LoadOrInit(ts.ConfigDir, ts.StoreDir, ts.KeysDir)
	require.NoError(t, err)
	require.NoError(t, ForceStoreRoot(t, ts.GetStoresRoot()))
	require.NoError(t, os.Setenv(NscHomeEnv, ts.ConfigDir))
	require.NoError(t, os.Setenv(store.NKeysPathEnv, ts.KeysDir))
	ForceOperator(t, opName)
	reloadTestStore(t, ts, opName)
}

// The owner of an account in a managed store does not have the operator key.
// The owner writes a rotation request, and the operator applies it.
func Test_PQ2AccountRotationRequest(t *testing.T) {
	tsOp := NewEmptyStore(t)
	defer tsOp.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP", "--alg", "mldsa44")
	require.NoError(t, err)
	reloadTestStore(t, tsOp, "OP")
	opRaw, err := tsOp.Store.ReadRawOperatorClaim()
	require.NoError(t, err)
	opFile := filepath.Join(tsOp.Dir, "OP.jwt")
	require.NoError(t, os.WriteFile(opFile, opRaw, 0600))

	// A is classical and B is post-quantum. Each has a user that its principal key signed.
	type account struct {
		name   string
		alg    string
		claim  *jwt.AccountClaims
		oldKP  nkeys.KeyPair
		file   string
		newPub string
	}
	accounts := []*account{{name: "A", alg: "ed25519"}, {name: "B", alg: "mldsa44"}, {name: "C", alg: "ed25519"}}
	for _, a := range accounts {
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", a.name, "--alg", a.alg)
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddUserCmd(), "--account", a.name, "--name", "u")
		require.NoError(t, err)
		a.claim, err = tsOp.Store.ReadAccountClaim(a.name)
		require.NoError(t, err)
		a.oldKP, err = tsOp.KeyStore.GetKeyPair(a.claim.PrincipalID())
		require.NoError(t, err)
		raw, err := tsOp.Store.ReadRawAccountClaim(a.name)
		require.NoError(t, err)
		a.file = filepath.Join(tsOp.Dir, a.name+".jwt")
		require.NoError(t, os.WriteFile(a.file, raw, 0600))
		// the operator does not hold the keys of an account that it does not own
		require.NoError(t, tsOp.KeyStore.Remove(a.claim.PrincipalID()))
	}
	accA, accB, accC := accounts[0], accounts[1], accounts[2]

	// The owner has a managed store: the operator JWT, the accounts, and the account keys.
	tsOwner := NewEmptyStore(t)
	defer tsOwner.Done(t)
	_, err = ExecuteCmd(createAddOperatorCmd(), "--url", opFile)
	require.NoError(t, err)
	reloadTestStore(t, tsOwner, "OP")
	require.True(t, tsOwner.Store.IsManaged())
	for _, a := range accounts {
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", a.file)
		require.NoError(t, err)
	}
	for _, a := range []*account{accA, accB} {
		_, err = tsOwner.KeyStore.Store(a.oldKP)
		require.NoError(t, err)
	}
	reqFile := func(a *account) string { return filepath.Join(tsOwner.Dir, a.name+"-rotation.jwt") }

	// A managed store writes a request. It does not apply one, and it does not
	// decide whether the old key stays as a signing key.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--request", reqFile(accA))
	require.ErrorContains(t, err, "managed store cannot apply")
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "-o", reqFile(accA), "--keep-previous-signing-key")
	require.ErrorContains(t, err, "--keep-previous-signing-key is for the operator")
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "-o", reqFile(accA), "--expires", "bad")
	require.ErrorContains(t, err, "invalid --expires")
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "-o", reqFile(accA), "--expires", "2000-01-01")
	require.ErrorContains(t, err, "future")
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "-o", reqFile(accA), "--force", "--old-key", "x")
	require.ErrorContains(t, err, "--force")

	// With the old key, the old key signs the request: for a classical and for
	// a post-quantum account.
	for _, a := range []*account{accA, accB} {
		out, err := ExecuteCmd(createReIssueAccountCmd(), "--name", a.name, "-o", reqFile(a), "--expires", "1h")
		require.NoError(t, err)
		require.Contains(t, out.Out+out.Err, "send it to the operator")
		raw, err := os.ReadFile(reqFile(a))
		require.NoError(t, err)
		var byPrincipal bool
		a.newPub, byPrincipal, err = verifyRotationRequest(string(raw), a.claim, time.Now())
		require.NoError(t, err)
		require.True(t, byPrincipal)
		require.True(t, nkeys.Algorithm(a.newPub).IsPostQuantum())
		gc, err := store.GenericClaims(string(raw))
		require.NoError(t, err)
		require.InDelta(t, time.Now().Add(time.Hour).Unix(), gc.Expires, 60)
		// the owner keeps the new key, and the account in the store does not change
		require.True(t, tsOwner.KeyStore.HasPrivateKey(a.newPub))
		local, err := tsOwner.Store.ReadAccountClaim(a.name)
		require.NoError(t, err)
		require.Equal(t, a.claim.PrincipalID(), local.PrincipalID())
	}

	// Without the old key, the command fails and names --force. With --force,
	// the new key signs the request.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "C", "-o", reqFile(accC))
	require.ErrorContains(t, err, "--force if the key is lost")
	out, err := ExecuteCmd(createReIssueAccountCmd(), "--name", "C", "-o", reqFile(accC), "--force")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "did not sign the request")
	raw, err := os.ReadFile(reqFile(accC))
	require.NoError(t, err)
	var byPrincipal bool
	accC.newPub, byPrincipal, err = verifyRotationRequest(string(raw), accC.claim, time.Now())
	require.NoError(t, err)
	require.False(t, byPrincipal)

	// The operator applies the requests.
	useTestStore(t, tsOp, "OP")
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--request", reqFile(accA), "--alg", "mldsa44")
	require.ErrorContains(t, err, "--request cannot be combined")
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--request", reqFile(accA), "--expires", "1h")
	require.ErrorContains(t, err, "--expires")
	// a request for another account
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--request", reqFile(accB))
	require.ErrorContains(t, err, "rotation request is for account")

	for _, a := range []*account{accA, accB} {
		out, err := ExecuteCmd(createReIssueAccountCmd(), "--name", a.name, "--request", reqFile(a))
		require.NoError(t, err)
		// the user that the old key signed is reported
		require.Contains(t, out.Out+out.Err, "will fail authentication")
		require.NotContains(t, out.Out+out.Err, "without proof")
		got, err := tsOp.Store.ReadAccountClaim(a.name)
		require.NoError(t, err)
		require.Equal(t, a.claim.Subject, got.Subject)
		require.Equal(t, a.newPub, got.PrincipalPublicKey())
		require.True(t, nkeys.IsValidOperatorID(got.Issuer))
		// the operator gets the public key only
		require.False(t, tsOp.KeyStore.HasPrivateKey(a.newPub))

		// the request does not apply a second time
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", a.name, "--request", reqFile(a))
		require.ErrorContains(t, err, "replaces principal key")
	}

	// A request that the old key did not sign needs --force.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "C", "--request", reqFile(accC))
	require.ErrorContains(t, err, "use --force to accept")
	before, err := tsOp.Store.ReadAccountClaim("C")
	require.NoError(t, err)
	require.Equal(t, accC.claim.PrincipalID(), before.PrincipalID())
	out, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "C", "--request", reqFile(accC), "--force", "--keep-previous-signing-key")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "without proof from the outgoing principal key")
	got, err := tsOp.Store.ReadAccountClaim("C")
	require.NoError(t, err)
	require.Equal(t, accC.newPub, got.PrincipalPublicKey())
	require.True(t, got.SigningKeys.Contains(accC.claim.PrincipalID()))

	// An operator that also owns the account can rotate a lost key with --force.
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "D", "--alg", "mldsa44")
	require.NoError(t, err)
	accD, err := tsOp.Store.ReadAccountClaim("D")
	require.NoError(t, err)
	require.NoError(t, tsOp.KeyStore.Remove(accD.PrincipalID()))
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "D")
	require.ErrorContains(t, err, "--force if the key is lost")
	out, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "D", "--force")
	require.NoError(t, err)
	require.Contains(t, out.Out+out.Err, "without proof from the outgoing principal key")
	gotD, err := tsOp.Store.ReadAccountClaim("D")
	require.NoError(t, err)
	require.NotEqual(t, accD.PrincipalID(), gotD.PrincipalID())
	require.True(t, tsOp.KeyStore.HasPrivateKey(gotD.PrincipalID()))
}

func Test_PQ2RotationRequestVerify(t *testing.T) {
	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	newKey := func(t *testing.T, alg nkeys.Alg) (nkeys.KeyPair, string) {
		kp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
		require.NoError(t, err)
		pub, err := kp.PublicKey()
		require.NoError(t, err)
		return kp, pub
	}
	now := time.Now()
	exp := now.Add(time.Hour).Unix()

	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44} {
		t.Run(alg.String(), func(t *testing.T) {
			oldKP, oldPub := newKey(t, alg)
			newKP, newPub := newKey(t, nkeys.AlgMLDSA44)
			skKP, skPub := newKey(t, alg)
			otherKP, _ := newKey(t, nkeys.AlgMLDSA44)

			ac := jwt.NewAccountClaims(oldPub)
			ac.Name = "A"
			ac.SigningKeys.Add(skPub)
			_, err := ac.Encode(okp)
			require.NoError(t, err)

			// the old key signs
			tok, err := encodeRotationRequest(ac, newPub, exp, oldKP)
			require.NoError(t, err)
			got, byPrincipal, err := verifyRotationRequest(tok, ac, now)
			require.NoError(t, err)
			require.True(t, byPrincipal)
			require.Equal(t, newPub, got)
			// white space around the token is accepted
			_, _, err = verifyRotationRequest("\n "+tok+"\n", ac, now)
			require.NoError(t, err)

			// the new key signs: valid, but not a proof of ownership
			forced, err := encodeRotationRequest(ac, newPub, exp, newKP)
			require.NoError(t, err)
			got, byPrincipal, err = verifyRotationRequest(forced, ac, now)
			require.NoError(t, err)
			require.False(t, byPrincipal)
			require.Equal(t, newPub, got)

			// expiry
			_, _, err = verifyRotationRequest(tok, ac, time.Unix(exp, 0))
			require.ErrorContains(t, err, "expired")
			noExp, err := encodeRotationRequest(ac, newPub, 0, oldKP)
			require.NoError(t, err)
			_, _, err = verifyRotationRequest(noExp, ac, now)
			require.ErrorContains(t, err, "no expiry")

			// a signing key, or a key that is not part of the account
			bySK, err := encodeRotationRequest(ac, newPub, exp, skKP)
			require.NoError(t, err)
			_, _, err = verifyRotationRequest(bySK, ac, now)
			require.ErrorContains(t, err, "a signing key cannot change the principal key")
			byOther, err := encodeRotationRequest(ac, newPub, exp, otherKP)
			require.NoError(t, err)
			_, _, err = verifyRotationRequest(byOther, ac, now)
			require.ErrorContains(t, err, "only the principal key")

			// another account
			_, otherPub := newKey(t, alg)
			otherAC := jwt.NewAccountClaims(otherPub)
			otherAC.Name = "B"
			_, _, err = verifyRotationRequest(tok, otherAC, now)
			require.ErrorContains(t, err, "rotation request is for account")

			// the account has a new principal key, so the request is stale
			rotated := *ac
			_, thirdPub := newKey(t, nkeys.AlgMLDSA44)
			require.NoError(t, rotated.SetPrincipal(thirdPub))
			_, _, err = verifyRotationRequest(tok, &rotated, now)
			require.ErrorContains(t, err, "replaces principal key")
			_, _, err = verifyRotationRequest(forced, &rotated, now)
			require.ErrorContains(t, err, "replaces principal key")

			// a signature that is not valid
			sig := tok[strings.LastIndex(tok, ".")+1:]
			flip := "A"
			if strings.HasPrefix(sig, "A") {
				flip = "B"
			}
			_, _, err = verifyRotationRequest(tok[:len(tok)-len(sig)]+flip+sig[1:], ac, now)
			require.ErrorContains(t, err, "signature is not valid")

			// tokens that are not a request
			accTok, err := ac.Encode(okp)
			require.NoError(t, err)
			_, _, err = verifyRotationRequest(accTok, ac, now)
			require.ErrorContains(t, err, "not an account rotation request")
			_, _, err = verifyRotationRequest("junk", ac, now)
			require.ErrorContains(t, err, "not an account rotation request")

			// a version that this code does not know
			gc := jwt.NewGenericClaims(ac.Subject)
			gc.Expires = exp
			gc.Data["type"] = rotationRequestType
			gc.Data[rotationVersionField] = rotationRequestVersion + 1
			gc.Data[rotationFromField] = ac.PrincipalID()
			gc.Data[rotationToField] = newPub
			v2, err := gc.Encode(oldKP)
			require.NoError(t, err)
			_, _, err = verifyRotationRequest(v2, ac, now)
			require.ErrorContains(t, err, "is not supported")

			// the new key must be an account public key
			gc.Data[rotationVersionField] = rotationRequestVersion
			gc.Data[rotationToField] = ac.Subject[:10]
			bad, err := gc.Encode(oldKP)
			require.NoError(t, err)
			_, _, err = verifyRotationRequest(bad, ac, now)
			require.ErrorContains(t, err, "valid account public key")
		})
	}
}
