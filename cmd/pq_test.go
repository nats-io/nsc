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
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/internal/fips"
	"github.com/stretchr/testify/require"
)

func Test_PQGreenfieldDefaultsAndAlgFlag(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// Default nsc add operator uses ML-DSA-44
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "OP_DEF")
	require.NoError(t, err)
	ts.SwitchOperator(t, "OP_DEF")
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(oc.Subject))

	// Explicit --alg overrides on operator creation
	for _, tc := range []struct {
		name string
		flag string
		want nkeys.Alg
	}{
		{"OP_ED", "ed25519", nkeys.AlgEd25519},
		{"OP_44", "mldsa44", nkeys.AlgMLDSA44},
		{"OP_65", "mldsa65", nkeys.AlgMLDSA65},
		{"OP_87", "mldsa87", nkeys.AlgMLDSA87},
	} {
		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", tc.name, "--alg", tc.flag)
		require.NoError(t, err)
		ts.SwitchOperator(t, tc.name)
		oc, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, tc.want, nkeys.Algorithm(oc.Subject), tc.name)
	}

	// Invalid --alg rejected
	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "OP_BAD", "--alg", "rsa2048")
	require.Error(t, err)
	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "OP_CURVE", "--alg", "x25519")
	require.Error(t, err)

	// generate nkey defaults & --alg overrides
	out, err := ExecuteCmd(createGenerateNKeyCmd(), "--operator")
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(out.Out), "\n")
	require.GreaterOrEqual(t, len(lines), 2)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(strings.TrimSpace(lines[1])))

	out, err = ExecuteCmd(createGenerateNKeyCmd(), "--account", "--alg", "ed25519")
	require.NoError(t, err)
	lines = strings.Split(strings.TrimSpace(out.Out), "\n")
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(strings.TrimSpace(lines[1])))

	out, err = ExecuteCmd(createGenerateNKeyCmd(), "--user", "--alg", "mldsa87")
	require.NoError(t, err)
	lines = strings.Split(strings.TrimSpace(out.Out), "\n")
	require.Equal(t, nkeys.AlgMLDSA87, nkeys.Algorithm(strings.TrimSpace(lines[1])))

	if fips.Enforced() {
		_, err = ExecuteCmd(createGenerateNKeyCmd(), "--curve")
		require.Error(t, err)
		require.Contains(t, err.Error(), "disabled in FIPS mode")
		_, err = ExecuteCmd(createGenerateNKeyCmd(), "--curve", "--alg", "xwing")
		require.Error(t, err)
		require.Contains(t, err.Error(), "disabled in FIPS mode")
		_, err = ExecuteCmd(createGenerateNKeyCmd(), "--curve", "--alg", "x25519")
		require.Error(t, err)
		require.Contains(t, err.Error(), "disabled in FIPS mode")
	} else {
		out, err = ExecuteCmd(createGenerateNKeyCmd(), "--curve")
		require.NoError(t, err)
		lines = strings.Split(strings.TrimSpace(out.Out), "\n")
		require.Equal(t, nkeys.AlgXWingMLDSA44, nkeys.Algorithm(strings.TrimSpace(lines[1])))

		out, err = ExecuteCmd(createGenerateNKeyCmd(), "--curve", "--alg", "x25519")
		require.NoError(t, err)
		lines = strings.Split(strings.TrimSpace(out.Out), "\n")
		require.Equal(t, nkeys.AlgX25519, nkeys.Algorithm(strings.TrimSpace(lines[1])))

		out, err = ExecuteCmd(createGenerateNKeyCmd(), "--curve", "--alg", "xwing")
		require.NoError(t, err)
		lines = strings.Split(strings.TrimSpace(out.Out), "\n")
		require.Equal(t, nkeys.AlgXWingMLDSA44, nkeys.Algorithm(strings.TrimSpace(lines[1])))
	}
}

func Test_PQAdaptiveInheritanceClassicalStore(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// Create classical Ed25519 operator with --sys
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "CLASSIC", "--alg", "ed25519", "--sys")
	require.NoError(t, err)
	ts.SwitchOperator(t, "CLASSIC")

	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(oc.Subject))

	sysAC, err := ts.Store.ReadAccountClaim("SYS")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(sysAC.Subject))
	sysUC, err := ts.Store.ReadUserClaim("SYS", "sys")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(sysUC.Subject))

	// Operator signing key inherits Ed25519
	_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
	require.NoError(t, err)
	oc, err = ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Len(t, oc.SigningKeys, 1)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(oc.SigningKeys[0]))

	// Account inherits Ed25519
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(ac.Subject))

	// Account signing key inherits Ed25519
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Len(t, ac.SigningKeys, 1)
	for k := range ac.SigningKeys {
		require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(k))
	}

	// User inherits Ed25519
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U")
	require.NoError(t, err)
	uc, err := ts.Store.ReadUserClaim("A", "U")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(uc.Subject))

	// Curve key for classical account inherits X25519 (or fails cleanly under FIPS)
	if fips.Enforced() {
		_, err = ExecuteCmd(createEditAuthorizationCallout(), "--account", "A", "--auth-user", uc.Subject, "--curve", "generate")
		require.Error(t, err)
		require.Contains(t, err.Error(), "disabled in FIPS mode")
	} else {
		_, err = ExecuteCmd(createEditAuthorizationCallout(), "--account", "A", "--auth-user", uc.Subject, "--curve", "generate")
		require.NoError(t, err)
		ac, err = ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgX25519, nkeys.Algorithm(ac.Authorization.XKey))
	}

	// Validation passes
	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)
}

func Test_PQAdaptiveInheritanceMLDSA65Store(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "PQ65", "--alg", "mldsa65", "--sys")
	require.NoError(t, err)
	ts.SwitchOperator(t, "PQ65")

	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(oc.Subject))

	// Operator signing key inherits ML-DSA-65
	_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
	require.NoError(t, err)
	oc, err = ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Len(t, oc.SigningKeys, 1)
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(oc.SigningKeys[0]))

	// Account inherits ML-DSA-65
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(ac.Subject))

	// Explicit --alg override on account creation
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A87", "--alg", "mldsa87")
	require.NoError(t, err)
	ac87, err := ts.Store.ReadAccountClaim("A87")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA87, nkeys.Algorithm(ac87.Subject))

	// Account signing key inherits account's ML-DSA-65
	_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
	require.NoError(t, err)
	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Len(t, ac.SigningKeys, 1)
	for k := range ac.SigningKeys {
		require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(k))
	}

	// User inherits signer's ML-DSA-65; explicit override works too
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U65")
	require.NoError(t, err)
	uc65, err := ts.Store.ReadUserClaim("A", "U65")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(uc65.Subject))

	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "UED", "--alg", "ed25519")
	require.NoError(t, err)
	ucEd, err := ts.Store.ReadUserClaim("A", "UED")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(ucEd.Subject))

	// Auth callout curve key on PQ account inherits X-Wing
	if !fips.Enforced() {
		_, err = ExecuteCmd(createEditAuthorizationCallout(), "--account", "A", "--auth-user", uc65.Subject, "--curve", "generate")
		require.NoError(t, err)
		ac, err = ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgXWingMLDSA44, nkeys.Algorithm(ac.Authorization.XKey))
	}

	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)
}

func Test_PQReissueOperatorAndAccountRollover(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// Start with classical Ed25519 operator, SYS account, app account A, and classical user U_OLD.
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "MIGRATE", "--alg", "ed25519", "--sys")
	require.NoError(t, err)
	ts.SwitchOperator(t, "MIGRATE")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U_OLD")
	require.NoError(t, err)

	origOP, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	origA, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	origSYS, err := ts.Store.ReadAccountClaim("SYS")
	require.NoError(t, err)

	// Reissuing account BEFORE operator rollover must fail with clear guidance.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44")
	require.Error(t, err)
	require.Contains(t, err.Error(), "post-quantum operator")

	// Roll operator from Ed25519 to ML-DSA-44, retaining old Ed25519 key as signing key.
	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--convert-to-signing-key")
	require.NoError(t, err)

	pqOP, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(pqOP.Subject))
	require.NotEmpty(t, pqOP.PublicKey)
	require.True(t, pqOP.HasSigningKey(origOP.Subject))

	// Invalid target algorithm on reissue account
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "ed25519")
	require.Error(t, err)

	// Hop 1: Roll account A from Ed25519 -> ML-DSA-44 with 30d consent expiry and 180d legacy auth cutoff.
	out, err := ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44", "--expires", "30d", "--auth-expires", "180d")
	require.NoError(t, err)
	require.Contains(t, out.Out, "rolled over from "+origA.Subject)
	require.Contains(t, out.Out, "set legacy auth cutoff")
	require.Contains(t, out.Out, "retained outgoing account key")

	rolledA, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(rolledA.Subject))
	require.NotEmpty(t, rolledA.PublicKey)
	require.True(t, pqOP.DidSign(rolledA))
	require.True(t, rolledA.SigningKeys.Contains(origA.Subject))
	require.Len(t, rolledA.Predecessors, 1)
	require.Equal(t, origA.Subject, rolledA.Predecessors[0].Account)
	require.NotZero(t, rolledA.Predecessors[0].LinkedAt)
	require.Greater(t, rolledA.Predecessors[0].AuthExpires, time.Now().Add(170*24*time.Hour).Unix())

	// Verify the attached SuccessionClaims cryptographically.
	sc, err := jwt.DecodeSuccessionClaims(rolledA.Predecessors[0].Token)
	require.NoError(t, err)
	require.Equal(t, rolledA.Subject, sc.Subject)
	require.Equal(t, origA.Subject, sc.Issuer)
	require.Equal(t, pqOP.Subject, sc.Audience)
	require.Greater(t, sc.Expires, time.Now().Add(25*24*time.Hour).Unix())
	require.Less(t, sc.Expires, rolledA.Predecessors[0].AuthExpires)

	// Legacy Ed25519 user still validates against rolled PQ account!
	oldUser, err := ts.Store.ReadUserClaim("A", "U_OLD")
	require.NoError(t, err)
	require.True(t, rolledA.DidSign(oldUser))

	// Add new PQ ML-DSA-44 user under rolled account A.
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "U_PQ")
	require.NoError(t, err)
	pqUser, err := ts.Store.ReadUserClaim("A", "U_PQ")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(pqUser.Subject))
	require.True(t, rolledA.DidSign(pqUser))

	// Hop 2: Roll account A again from ML-DSA-44 -> ML-DSA-65.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa65", "--expires", "60d")
	require.NoError(t, err)
	rolledA2, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.Equal(t, nkeys.AlgMLDSA65, nkeys.Algorithm(rolledA2.Subject))
	require.Len(t, rolledA2.Predecessors, 2)
	require.Equal(t, origA.Subject, rolledA2.Predecessors[0].Account)
	require.Equal(t, rolledA.Subject, rolledA2.Predecessors[1].Account)
	require.True(t, rolledA2.SigningKeys.Contains(origA.Subject))
	require.True(t, rolledA2.SigningKeys.Contains(rolledA.Subject))

	// Roll the system account SYS -> verify operator.SystemAccount is updated!
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "SYS", "--alg", "mldsa44")
	require.NoError(t, err)
	rolledSYS, err := ts.Store.ReadAccountClaim("SYS")
	require.NoError(t, err)
	require.NotEqual(t, origSYS.Subject, rolledSYS.Subject)
	require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(rolledSYS.Subject))
	updatedOP, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.Equal(t, rolledSYS.Subject, updatedOP.SystemAccount)

	// Validate the entire rolled store!
	_, err = ExecuteCmd(createValidateCommand(), "--all-accounts")
	require.NoError(t, err)

	// Describe output formats PQ cleanly (shows Algorithm, Predecessors, auth exp, no 2104-char pubkey dumps).
	descOut, err := ExecuteCmd(createDescribeAccountCmd(), "--name", "A")
	require.NoError(t, err)
	require.Contains(t, descOut.Out, "Algorithm")
	require.Contains(t, descOut.Out, "ml-dsa-65")
	require.Contains(t, descOut.Out, "Predecessors")
	require.Contains(t, descOut.Out, "auth exp ")
	require.Contains(t, descOut.Out, origA.Subject)
	require.Contains(t, descOut.Out, rolledA.Subject)
	require.NotContains(t, descOut.Out, rolledA2.PublicKey)

	// List keys shows canonical IDs and Algorithm column without raw 2104-char keys.
	listOut, err := ExecuteCmd(createListKeysCmd(), "-A")
	require.NoError(t, err)
	require.Contains(t, listOut.Out, "Algorithm")
	require.Contains(t, listOut.Out, "ml-dsa-65")
	require.Contains(t, listOut.Out, "ed25519")
	require.Contains(t, listOut.Out, rolledA2.Subject)
	require.NotContains(t, listOut.Out, rolledA2.PublicKey)

	// Describing a standalone PQ user JWT without store falls back to unverified decode with note.
	uRaw, err := ts.Store.ReadRawUserClaim("A", "U_PQ")
	require.NoError(t, err)
	standalonePath := filepath.Join(ts.Dir, "standalone_pq_user.jwt")
	require.NoError(t, WriteFile(standalonePath, uRaw))
	require.NoError(t, ForceStoreRoot(t, filepath.Join(ts.Dir, "empty_store_root")))
	jwtDescOut, err := ExecuteCmd(createDescribeJwtCmd(), "--file", standalonePath)
	require.NoError(t, err)
	require.Contains(t, jwtDescOut.Out, "U_PQ")
	require.Contains(t, jwtDescOut.Out, "not verified")
}

func Test_PQEmbeddedServerRolloverAndPush(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)

	// 1. Create classical Ed25519 operator + SYS + app account A + classical user u_legacy.
	_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "E2E", "--alg", "ed25519", "--sys")
	require.NoError(t, err)
	ts.SwitchOperator(t, "E2E")
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_legacy")
	require.NoError(t, err)

	// 2. Roll operator to ML-DSA-44 so server boots with PQ operator + retained Ed25519 signing key.
	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa44", "--convert-to-signing-key")
	require.NoError(t, err)

	// 3. Generate nats-resolver config and start embedded PQ nats-server.
	serverconf := filepath.Join(ts.Dir, "server.conf")
	_, err = ExecuteCmd(createServerConfigCmd(), "--nats-resolver", "--config-file", serverconf)
	require.NoError(t, err)
	data, err := os.ReadFile(serverconf)
	require.NoError(t, err)
	resolverDir := ts.AddSubDir(t, "resolver")
	data = bytes.ReplaceAll(data, []byte(`dir: './jwt'`), []byte(fmt.Sprintf(`dir: '%s'`, resolverDir)))
	require.NoError(t, os.WriteFile(serverconf, data, 0600))

	ports := ts.RunServerWithConfig(t, serverconf)
	require.NotNil(t, ports)
	require.NotEmpty(t, ports.Nats)

	_, err = ExecuteCmd(createEditOperatorCmd(), "--account-jwt-server-url", ports.Nats[0])
	require.NoError(t, err)

	// 4. Push classical account A to nats-server and verify u_legacy connects.
	_, err = ExecuteCmd(createPushCmd(), "-A")
	require.NoError(t, err)

	legacyCreds := ts.KeyStore.CalcUserCredsPath("A", "u_legacy")
	ncLegacyBefore, err := nats.Connect(ports.Nats[0], nats.UserCredentials(legacyCreds))
	require.NoError(t, err)
	ncLegacyBefore.Close()

	// 5. Roll account A from Ed25519 -> ML-DSA-44 and create a new ML-DSA-44 user u_pq.
	_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44", "--expires", "30d")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_pq")
	require.NoError(t, err)

	// 6. Push rolled account A to the running embedded PQ nats-server!
	pushOut, err := ExecuteCmd(createPushCmd(), "-a", "A")
	require.NoError(t, err)
	require.Contains(t, pushOut.Out, "pushed \"A\"")

	// 7. Verify BOTH legacy Ed25519 user AND new ML-DSA-44 user connect and communicate in account A!
	pqCreds := ts.KeyStore.CalcUserCredsPath("A", "u_pq")
	ncLegacy, err := nats.Connect(ports.Nats[0], nats.UserCredentials(legacyCreds))
	require.NoError(t, err)
	defer ncLegacy.Close()

	ncPQ, err := nats.Connect(ports.Nats[0], nats.UserCredentials(pqCreds))
	require.NoError(t, err)
	defer ncPQ.Close()

	sub, err := ncPQ.SubscribeSync("pq.rollover.test")
	require.NoError(t, err)
	require.NoError(t, ncPQ.Flush())

	require.NoError(t, ncLegacy.Publish("pq.rollover.test", []byte("hello-from-ed25519")))
	require.NoError(t, ncLegacy.Flush())

	msg, err := sub.NextMsg(2 * time.Second)
	require.NoError(t, err)
	require.Equal(t, "hello-from-ed25519", string(msg.Data))
}

func Test_PQReviewHardening(t *testing.T) {
	// 1. StoreRaw rejects path traversal in claim names.
	t.Run("StoreRawRejectsPathTraversal", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		akp, err := nkeys.CreateAccount()
		require.NoError(t, err)
		apub, _ := akp.PublicKey()
		ac := jwt.NewAccountClaims(apub)
		ac.Name = "../escaped"
		tok, err := ac.Encode(ts.OperatorKey)
		require.NoError(t, err)
		require.Error(t, ts.Store.StoreRaw([]byte(tok)))
	})

	// 2. push --prune createMapping includes predecessor IDs so rolled accounts aren't deleted.
	t.Run("PruneMappingPreservesPredecessors", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
		require.NoError(t, err)
		oldAC, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44")
		require.NoError(t, err)
		newAC, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)

		ctx, err := NewActx(createPushCmd(), nil)
		require.NoError(t, err)
		rep := store.NewReport(store.OK, "test")
		m, err := createMapping(ctx, rep, []string{"A"})
		require.NoError(t, err)
		require.Equal(t, "A", m[newAC.Subject])
		require.Equal(t, "A", m[oldAC.Subject])
	})

	// 3. reissue operator --alg ed25519 refuses to strand PQ accounts and rejects invalid -K.
	t.Run("ReissueOperatorPreflightAndInvalidPrivateKey", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		ts.AddAccount(t, "PQAcc")
		origOp, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)

		// Rotating to Ed25519 without --convert-to-signing-key must fail without mutating operator JWT.
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "ed25519")
		require.Error(t, err)
		afterOp, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, origOp.Subject, afterOp.Subject)

		// Invalid -K (user seed) must fail rather than silently generating a random operator key.
		ukp, err := nkeys.CreateUser()
		require.NoError(t, err)
		useed, _ := ukp.Seed()
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "-K", string(useed))
		require.Error(t, err)
		afterOp2, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, origOp.Subject, afterOp2.Subject)
	})

	// 4. reissue account: seed redaction, duplicate identity rejection, system account preflight.
	t.Run("ReissueAccountHardening", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		ts.AddAccount(t, "A")
		ts.AddAccount(t, "B")
		bAC, err := ts.Store.ReadAccountClaim("B")
		require.NoError(t, err)
		bSeed, err := ts.KeyStore.GetSeed(bAC.Subject)
		require.NoError(t, err)

		// Reusing B's key for A must be rejected.
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--new-key", bSeed)
		require.Error(t, err)
		require.Contains(t, err.Error(), "already in use")

		// Wrong-role seed must NOT appear in error output.
		ukp, err := nkeys.CreateUser()
		require.NoError(t, err)
		useed, _ := ukp.Seed()
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--new-key", string(useed))
		require.Error(t, err)
		require.NotContains(t, err.Error(), string(useed))

		// System account rollover must fail upfront (without storing rolled account) if operator primary seed is missing.
		_, err = ExecuteCmd(createEditOperatorCmd(), "--sk", "generate")
		require.NoError(t, err)
		op, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditOperatorCmd(), "--system-account", bAC.Subject)
		require.NoError(t, err)
		require.NoError(t, ts.KeyStore.Remove(op.Subject))
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "B", "--alg", "mldsa65")
		require.Error(t, err)
		require.Contains(t, err.Error(), "operator primary private key")
		bAfter, err := ts.Store.ReadAccountClaim("B")
		require.NoError(t, err)
		require.Equal(t, bAC.Subject, bAfter.Subject)
	})

	// 5. import account rollover CSR validates consent audience/expiry and stamps LinkedAt.
	t.Run("ImportAccountRolloverCSRVerification", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
		require.NoError(t, err)
		oldAC, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		oldKP, err := ts.KeyStore.GetKeyPair(oldAC.Subject)
		require.NoError(t, err)
		op, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)

		newKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		newPub, _ := newKP.PublicKey()
		newID, _ := newKP.ID()

		// Wrong audience CSR must be rejected!
		otherOp, _ := nkeys.CreateOperator()
		otherOpID, _ := otherOp.ID()
		badSC := jwt.NewSuccessionClaims(newID)
		badSC.Audience = otherOpID
		badSC.Expires = time.Now().UTC().Add(time.Hour).Unix()
		badSCTok, err := badSC.Encode(oldKP)
		require.NoError(t, err)
		badCSR := jwt.NewAccountClaims(newPub)
		badCSR.Name = "A"
		badCSR.Predecessors = []jwt.AccountPredecessor{{Account: oldAC.Subject, Token: badSCTok, LinkedAt: 12345}}
		badCSRTok, err := badCSR.Encode(newKP)
		require.NoError(t, err)
		badFile := filepath.Join(ts.Dir, "bad-csr.jwt")
		require.NoError(t, os.WriteFile(badFile, []byte(badCSRTok), 0600))
		out, err := ExecuteCmd(createImportAccountCmd(), "--file", badFile, "--overwrite")
		require.Error(t, err)
		require.Contains(t, out.Err+out.Out, "invalid rollover succession request")

		// Valid CSR overwrites A cleanly and Operator stamps fresh LinkedAt!
		goodSC := jwt.NewSuccessionClaims(newID)
		goodSC.Audience = op.Subject
		goodSC.Expires = time.Now().UTC().Add(time.Hour).Unix()
		goodSCTok, err := goodSC.Encode(oldKP)
		require.NoError(t, err)
		goodCSR := jwt.NewAccountClaims(newPub)
		goodCSR.Name = "A"
		goodCSR.Predecessors = []jwt.AccountPredecessor{{Account: oldAC.Subject, Token: goodSCTok}}
		goodCSRTok, err := goodCSR.Encode(newKP)
		require.NoError(t, err)
		goodFile := filepath.Join(ts.Dir, "good-csr.jwt")
		require.NoError(t, os.WriteFile(goodFile, []byte(goodCSRTok), 0600))
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", goodFile, "--overwrite")
		require.NoError(t, err)
		rolled, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		require.Equal(t, newID, rolled.Subject)
		require.Len(t, rolled.Predecessors, 1)
		require.Greater(t, rolled.Predecessors[0].LinkedAt, int64(0))
	})

	// 6. import account --force validates succession consent on foreign-operator-signed accounts
	// and updates operator.SystemAccount when importing a rolled SYS account.
	t.Run("ImportAccountForceSuccessionAndSystemAccountUpdate", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "SYS", "--alg", "ed25519")
		require.NoError(t, err)
		origSYS, err := ts.Store.ReadAccountClaim("SYS")
		require.NoError(t, err)
		_, err = ExecuteCmd(createEditOperatorCmd(), "--system-account", origSYS.Subject)
		require.NoError(t, err)
		origSysKP, err := ts.KeyStore.GetKeyPair(origSYS.Subject)
		require.NoError(t, err)
		op, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)

		// Foreign PQ operator signs a rollover account with wrong audience — --force must reject it!
		foreignOp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		foreignOpPub, _ := foreignOp.PublicKey()
		foreignOpID, _ := foreignOp.ID()

		newSysKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		newSysPub, _ := newSysKP.PublicKey()
		newSysID, _ := newSysKP.ID()

		wrongAudSC := jwt.NewSuccessionClaims(newSysID)
		wrongAudSC.Audience = foreignOpID
		wrongAudSC.Expires = time.Now().UTC().Add(time.Hour).Unix()
		wrongAudTok, err := wrongAudSC.Encode(origSysKP)
		require.NoError(t, err)
		foreignAC := jwt.NewAccountClaims(newSysPub)
		foreignAC.Name = "SYS"
		foreignAC.Predecessors = []jwt.AccountPredecessor{{
			Account:  origSYS.Subject,
			Token:    wrongAudTok,
			LinkedAt: time.Now().UTC().Unix(),
		}}
		foreignTok, err := foreignAC.Encode(foreignOp)
		require.NoError(t, err)
		foreignFile := filepath.Join(ts.Dir, "foreign-rollover.jwt")
		require.NoError(t, os.WriteFile(foreignFile, []byte(foreignTok), 0600))
		out, err := ExecuteCmd(createImportAccountCmd(), "--file", foreignFile, "--overwrite", "--force", "--issuer-key", foreignOpPub)
		require.Error(t, err)
		require.Contains(t, out.Err+out.Out, "invalid rollover succession request")

		// Valid self-signed CSR for SYS updates operator.SystemAccount!
		goodSC := jwt.NewSuccessionClaims(newSysID)
		goodSC.Audience = op.Subject
		goodSC.Expires = time.Now().UTC().Add(time.Hour).Unix()
		goodSCTok, err := goodSC.Encode(origSysKP)
		require.NoError(t, err)
		goodSysCSR := jwt.NewAccountClaims(newSysPub)
		goodSysCSR.Name = "SYS"
		goodSysCSR.Predecessors = []jwt.AccountPredecessor{{Account: origSYS.Subject, Token: goodSCTok}}
		goodSysTok, err := goodSysCSR.Encode(newSysKP)
		require.NoError(t, err)
		goodSysFile := filepath.Join(ts.Dir, "good-sys-csr.jwt")
		require.NoError(t, os.WriteFile(goodSysFile, []byte(goodSysTok), 0600))
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", goodSysFile, "--overwrite")
		require.NoError(t, err)

		updatedOp, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		require.Equal(t, newSysID, updatedOp.SystemAccount)
	})

	// 7. reissue account rejects --new-key matching own predecessor or own signing key.
	t.Run("ReissueAccountRejectsCycleAndOwnSigningKey", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		ts.AddAccount(t, "A")
		origAC, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		origSeed, err := ts.KeyStore.GetSeed(origAC.Subject)
		require.NoError(t, err)

		_, err = ExecuteCmd(createEditAccount(), "--name", "A", "--sk", "generate")
		require.NoError(t, err)
		acWithSK, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		skID := store.CanonicalKeyID(acWithSK.SigningKeys.Keys()[0])
		skSeed, err := ts.KeyStore.GetSeed(skID)
		require.NoError(t, err)

		// Own signing key cannot be used as --new-key.
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--new-key", skSeed)
		require.Error(t, err)
		require.Contains(t, err.Error(), "already a signing key")

		// Roll once to a fresh key, then attempt to roll back to own predecessor (cycle).
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa65", "--convert-to-signing-key=false")
		require.NoError(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--new-key", origSeed)
		require.Error(t, err)
		require.Contains(t, err.Error(), "predecessors")
	})

	// 8. NKeyConfigBuilder verifies deferred PQ accounts once operator arrives, rejects missing operator,
	// and preserves pre-rollover users of rolled accounts.
	t.Run("NKeyConfigBuilderDefersAndHandlesRolledUsers", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		_, err := ExecuteCmd(CreateAddAccountCmd(), "--name", "A", "--alg", "ed25519")
		require.NoError(t, err)
		_, err = ExecuteCmd(CreateAddUserCmd(), "--account", "A", "--name", "u_legacy")
		require.NoError(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "mldsa44")
		require.NoError(t, err)

		opRaw, err := ts.Store.Read(store.JwtName("O"))
		require.NoError(t, err)
		accRaw, err := ts.Store.Read(store.Accounts, "A", store.JwtName("A"))
		require.NoError(t, err)
		uRaw, err := ts.Store.Read(store.Accounts, "A", store.Users, store.JwtName("u_legacy"))
		require.NoError(t, err)
		uc, err := ts.Store.ReadUserClaim("A", "u_legacy")
		require.NoError(t, err)

		// Without operator JWT, Generate() must fail instead of trusting unverified PQ account.
		bNoOp := NewNKeyConfigBuilder()
		require.NoError(t, bNoOp.Add(accRaw))
		_, err = bNoOp.Generate()
		require.Error(t, err)

		// Adding account before operator succeeds once operator arrives, and includes pre-rollover user!
		bDeferred := NewNKeyConfigBuilder()
		require.NoError(t, bDeferred.Add(accRaw))
		require.NoError(t, bDeferred.Add(uRaw))
		require.NoError(t, bDeferred.Add(opRaw))
		conf, err := bDeferred.Generate()
		require.NoError(t, err)
		require.Contains(t, string(conf), uc.SubjectPublicKey())
		require.Error(t, bDeferred.SetOutputDir("/tmp"))
		require.Error(t, bDeferred.SetSystemAccount("A"))
	})
}

func Test_PQCoverageAdditions(t *testing.T) {
	// 1. cmd/alg.go helper branches.
	t.Run("AlgHelpers", func(t *testing.T) {
		a, err := parseSigningAlg("", nkeys.AlgUnknown)
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgMLDSA44, a)

		_, err = parseSigningAlg("xwing", nkeys.AlgMLDSA44)
		require.Error(t, err)
		_, err = parseSigningAlg("bogus", nkeys.AlgMLDSA44)
		require.Error(t, err)

		c, err := parseCurveAlg("", nkeys.AlgUnknown)
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgXWingMLDSA44, c)
		c, err = parseCurveAlg("x25519", nkeys.AlgUnknown)
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgX25519, c)
		c, err = parseCurveAlg("x-wing", nkeys.AlgUnknown)
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgXWingMLDSA44, c)
		_, err = parseCurveAlg("mldsa44", nkeys.AlgUnknown)
		require.Error(t, err)
		_, err = parseCurveAlg("bogus", nkeys.AlgUnknown)
		require.Error(t, err)

		pAlg, err := parseAlgForPrefix(nkeys.PrefixByteCurve, "xwing", nkeys.AlgUnknown)
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgXWingMLDSA44, pAlg)
		pAlg, err = parseAlgForPrefix(nkeys.PrefixByteAccount, "ml-dsa-87", nkeys.AlgUnknown)
		require.NoError(t, err)
		require.Equal(t, nkeys.AlgMLDSA87, pAlg)

		require.Equal(t, nkeys.AlgX25519, curveAlgForSigningAlg(nkeys.AlgEd25519))
		require.Equal(t, nkeys.AlgXWingMLDSA44, curveAlgForSigningAlg(nkeys.AlgMLDSA44))
		require.Equal(t, nkeys.AlgMLDSA44, signingAlgFromKey("invalid"))
		require.Equal(t, nkeys.AlgMLDSA87, signingAlgFromKey(func() string {
			kp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA87)
			id, _ := kp.ID()
			return id
		}()))

		if !fips.Enforced() {
			ckp, err := createPairWithAlg(nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44, "test")
			require.NoError(t, err)
			require.Equal(t, nkeys.AlgXWingMLDSA44, ckp.Algorithm())
		}
	})

	// 2. cmd/describer.go: SuccessionDescriber & ImportDescriber activation loading (verified, unverified, remote).
	t.Run("DescriberSuccessionAndActivations", func(t *testing.T) {
		ts := NewTestStore(t, "O")
		defer ts.Done(t)
		ts.AddAccount(t, "EXP")
		ts.AddAccount(t, "IMP")
		expAC, err := ts.Store.ReadAccountClaim("EXP")
		require.NoError(t, err)
		impAC, err := ts.Store.ReadAccountClaim("IMP")
		require.NoError(t, err)
		expKP, err := ts.KeyStore.GetKeyPair(expAC.Subject)
		require.NoError(t, err)

		// SuccessionDescriber
		newKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
		require.NoError(t, err)
		newID, _ := newKP.ID()
		op, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)
		sc := jwt.NewSuccessionClaims(newID)
		sc.Audience = op.Subject
		sc.Expires = time.Now().UTC().Add(24 * time.Hour).Unix()
		scTok, err := sc.Encode(expKP)
		require.NoError(t, err)
		decodedSC, err := jwt.DecodeSuccessionClaims(scTok)
		require.NoError(t, err)
		sdesc := NewSuccessionDescriber(*decodedSC).Describe()
		require.Contains(t, sdesc, "Succession Consent")
		require.Contains(t, sdesc, newID)

		// Verified local PQ activation
		act := jwt.NewActivationClaims(impAC.Subject)
		act.Name = "priv"
		act.ImportSubject = "priv.>"
		act.ImportType = jwt.Stream
		act.Expires = time.Now().UTC().Add(time.Hour).Unix()
		actTok, err := act.Encode(expKP)
		require.NoError(t, err)

		impVerified := jwt.Import{Name: "priv", Subject: "priv.>", Account: expAC.Subject, Token: actTok, Type: jwt.Stream}
		idVerified := NewImportDescriber(impVerified)
		gotAct, err := idVerified.LoadActivation()
		require.NoError(t, err)
		require.Equal(t, "priv", gotAct.Name)
		out := NewImportsDescriber(jwt.Imports{&impVerified}).Describe()
		require.Contains(t, out, "priv.>")
		require.NotContains(t, out, "(unverified)")

		// Foreign PQ activation (unverified fallback with "(unverified)" marker)
		foreignAKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		foreignID, _ := foreignAKP.ID()
		foreignAct := jwt.NewActivationClaims(impAC.Subject)
		foreignAct.Name = "foreign"
		foreignAct.ImportSubject = "foreign.>"
		foreignAct.ImportType = jwt.Service
		foreignAct.Expires = time.Now().UTC().Add(time.Hour).Unix()
		foreignTok, err := foreignAct.Encode(foreignAKP)
		require.NoError(t, err)

		impForeign := jwt.Import{Name: "foreign", Subject: "foreign.>", Account: foreignID, Token: foreignTok, Type: jwt.Service}
		outForeign := NewImportsDescriber(jwt.Imports{&impForeign}).Describe()
		require.Contains(t, outForeign, "(unverified)")

		// Remote URL activation
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(actTok))
		}))
		defer srv.Close()
		impRemote := jwt.Import{Name: "rem", Subject: "priv.>", Account: expAC.Subject, Token: srv.URL + "/act.jwt", Type: jwt.Stream}
		idRemote := NewImportDescriber(impRemote)
		require.True(t, idRemote.IsRemoteImport())
		remAct, err := idRemote.LoadActivation()
		require.NoError(t, err)
		require.Equal(t, "priv", remAct.Name)
	})

	// 3. cmd/reissueaccount.go & cmd/reissueoperator.go validation/error/flag branches.
	t.Run("ReissueValidationBranches", func(t *testing.T) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)
		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", "CL", "--alg", "ed25519")
		require.NoError(t, err)
		ts.SwitchOperator(t, "CL")
		_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
		require.NoError(t, err)

		// Account rollover under classical operator fails.
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A")
		require.Error(t, err)
		require.Contains(t, err.Error(), "post-quantum operator")

		// Reissue operator with invalid --alg fails.
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "bogus")
		require.Error(t, err)

		// Reissue operator with explicit --name and --alg mldsa44 --convert-to-signing-key succeeds.
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--name", "CL", "--alg", "mldsa44", "--convert-to-signing-key")
		require.NoError(t, err)

		// Reissue account validation edge cases.
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--alg", "ed25519")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--expires", "bad-date")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--expires", "2000-01-01")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--auth-expires", "bad-date")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--auth-expires", "2000-01-01")
		require.Error(t, err)
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--audience", "NOT_AN_OPERATOR")
		require.Error(t, err)

		// --old-key mismatch rejected; --old-key with valid seed & --new-key with valid PQ seed & --audience succeeds!
		wrongAKP, err := nkeys.CreateAccount()
		require.NoError(t, err)
		wrongSeed, _ := wrongAKP.Seed()
		_, err = ExecuteCmd(createReIssueAccountCmd(), "--name", "A", "--old-key", string(wrongSeed))
		require.Error(t, err)

		aClaim, err := ts.Store.ReadAccountClaim("A")
		require.NoError(t, err)
		aSeed, err := ts.KeyStore.GetSeed(aClaim.Subject)
		require.NoError(t, err)
		newAKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
		require.NoError(t, err)
		newSeed, _ := newAKP.Seed()
		op, err := ts.Store.ReadOperatorClaim()
		require.NoError(t, err)

		_, err = ExecuteCmd(createReIssueAccountCmd(), "--account", "A", "--old-key", aSeed, "--new-key", string(newSeed), "--audience", op.Subject, "--auth-expires", "90d")
		require.NoError(t, err)

		// Unreadable account blocks reissue operator before mutating operator JWT.
		require.NoError(t, os.WriteFile(filepath.Join(ts.Store.Dir, store.Accounts, "A", store.JwtName("A")), []byte("not-a-jwt"), 0o600))
		_, err = ExecuteCmd(createReIssueOperatorCmd(), "--alg", "mldsa65")
		require.Error(t, err)
	})

	// 4. cmd/migrate.go & cmd/importaccount.go --issuer-key and foreign PQ verification paths.
	t.Run("MigrateAndImportForeignPQ", func(t *testing.T) {
		ts := NewTestStore(t, "DEST")
		defer ts.Done(t)

		// Foreign PQ operator (not in local store root) signs an account JWT.
		foreignOp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		foreignOpPub, _ := foreignOp.PublicKey()
		foreignAcc, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
		require.NoError(t, err)
		foreignAccPub, _ := foreignAcc.PublicKey()
		_, err = ts.KeyStore.Store(foreignAcc)
		require.NoError(t, err)

		fac := jwt.NewAccountClaims(foreignAccPub)
		fac.Name = "FACC"
		facTok, err := fac.Encode(foreignOp)
		require.NoError(t, err)
		facFile := filepath.Join(ts.Dir, "facc.jwt")
		require.NoError(t, os.WriteFile(facFile, []byte(facTok), 0o600))

		// migrate without --issuer-key fails cleanly (never trusts unverified PQ JWT).
		_, err = ExecuteCmd(createMigrateCmd(), "--url", facFile)
		require.Error(t, err)

		// migrate with invalid --issuer-key fails.
		_, err = ExecuteCmd(createMigrateCmd(), "--url", facFile, "--issuer-key", "not-a-key")
		require.Error(t, err)

		// migrate with valid --issuer-key verifies and fails/succeeds based on store operator match.
		_, err = ExecuteCmd(createMigrateCmd(), "--url", facFile, "--operator-dir", ts.Store.Dir)
		require.Error(t, err)

		// import account without --issuer-key fails with helpful hint; with invalid --issuer-key fails; with valid --issuer-key + --force succeeds!
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", facFile, "--force")
		require.Error(t, err)
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", facFile, "--force", "--issuer-key", "bad-key")
		require.Error(t, err)
		_, err = ExecuteCmd(createImportAccountCmd(), "--file", facFile, "--force", "--issuer-key", foreignOpPub)
		require.NoError(t, err)

		imported, err := ts.Store.ReadAccountClaim("FACC")
		require.NoError(t, err)
		require.Equal(t, fac.Subject, imported.Subject)
	})
}
