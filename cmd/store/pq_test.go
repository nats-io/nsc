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

package store

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/internal/fips"
	"github.com/stretchr/testify/require"
)

func TestPQ_KeyStoreCanonicalIDFilenames(t *testing.T) {
	KeyStorePath = t.TempDir()
	ks := NewKeyStore("pq_test")

	cases := []struct {
		name   string
		prefix nkeys.PrefixByte
		alg    nkeys.Alg
		idLen  int
	}{
		{"ed25519-op", nkeys.PrefixByteOperator, nkeys.AlgEd25519, 56},
		{"mldsa44-op", nkeys.PrefixByteOperator, nkeys.AlgMLDSA44, 60},
		{"mldsa65-acc", nkeys.PrefixByteAccount, nkeys.AlgMLDSA65, 85},
		{"mldsa87-usr", nkeys.PrefixByteUser, nkeys.AlgMLDSA87, 111},
		{"xwing-curve", nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44, 60},
	}
	if !fips.Enforced() {
		cases = append(cases,
			struct {
				name   string
				prefix nkeys.PrefixByte
				alg    nkeys.Alg
				idLen  int
			}{"x25519-curve", nkeys.PrefixByteCurve, nkeys.AlgX25519, 56},
		)
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kp, err := nkeys.CreatePairWithAlg(tc.prefix, tc.alg)
			require.NoError(t, err)

			id, err := kp.ID()
			require.NoError(t, err)
			require.Len(t, id, tc.idLen)

			pub, err := kp.PublicKey()
			require.NoError(t, err)
			require.Equal(t, id, CanonicalKeyID(pub))
			require.Equal(t, id, CanonicalKeyID(id))

			require.True(t, IsPublicKey(tc.prefix, id))
			require.True(t, IsPublicKey(tc.prefix, pub))
			gotPrefix, err := PubKeyType(id)
			require.NoError(t, err)
			require.Equal(t, tc.prefix, gotPrefix)
			gotPrefix, err = PubKeyType(pub)
			require.NoError(t, err)
			require.Equal(t, tc.prefix, gotPrefix)

			fp, err := ks.Store(kp)
			require.NoError(t, err)
			require.Equal(t, id+NKeyExtension, filepath.Base(fp))
			require.FileExists(t, fp)

			// Both canonical ID and full public key resolve to the exact same file.
			require.Equal(t, fp, ks.GetKeyPath(id))
			require.Equal(t, fp, ks.GetKeyPath(pub))
			require.True(t, ks.HasPrivateKey(id))
			require.True(t, ks.HasPrivateKey(pub))

			gotByID, err := ks.GetKeyPair(id)
			require.NoError(t, err)
			require.NotNil(t, gotByID)
			require.True(t, Match(id, gotByID))
			require.True(t, Match(pub, gotByID))

			gotByPub, err := ks.GetKeyPair(pub)
			require.NoError(t, err)
			require.NotNil(t, gotByPub)
			gotPubStr, err := gotByPub.PublicKey()
			require.NoError(t, err)
			require.Equal(t, pub, gotPubStr)

			pkLookup, err := ks.GetPublicKey(id)
			require.NoError(t, err)
			require.Equal(t, pub, pkLookup)

			require.NoError(t, ks.Remove(pub))
			require.False(t, ks.HasPrivateKey(id))
			require.False(t, ks.HasPrivateKey(pub))
		})
	}
}

func TestPQ_StoreDecodeChainAndPrincipalKeys(t *testing.T) {
	KeyStorePath = t.TempDir()
	storeDir := t.TempDir()

	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
		t.Run(alg.String(), func(t *testing.T) {
			opName := "OP_" + alg.String()
			okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)

			s, err := CreateStore(opName, storeDir, &NamedKey{Name: opName, KP: okp})
			require.NoError(t, err)

			oskp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			osPub, err := oskp.PublicKey()
			require.NoError(t, err)

			oc, err := s.ReadOperatorClaim()
			require.NoError(t, err)
			oc.SigningKeys.Add(osPub)
			opTok, err := oc.Encode(okp)
			require.NoError(t, err)
			require.NoError(t, s.StoreRaw([]byte(opTok)))

			akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			aPub, err := akp.PublicKey()
			require.NoError(t, err)
			aID, err := akp.ID()
			require.NoError(t, err)

			askp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			asPub, err := askp.PublicKey()
			require.NoError(t, err)

			ac := jwt.NewAccountClaims(aPub)
			ac.Name = "A"
			ac.SigningKeys.Add(asPub)
			accTok, err := ac.Encode(oskp)
			require.NoError(t, err)
			require.NoError(t, s.StoreRaw([]byte(accTok)))

			// User signed by account signing key
			ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, alg)
			require.NoError(t, err)
			uPub, err := ukp.PublicKey()
			require.NoError(t, err)
			uc := jwt.NewUserClaims(uPub)
			uc.Name = "U"
			uc.IssuerAccount = aID
			uTok, err := uc.Encode(askp)
			require.NoError(t, err)
			require.NoError(t, s.StoreRaw([]byte(uTok)))

			gotUC, err := s.ReadUserClaim("A", "U")
			require.NoError(t, err)
			require.Equal(t, uc.Subject, gotUC.Subject)

			// Activation signed by account signing key
			targetKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			targetID, err := targetKP.ID()
			require.NoError(t, err)
			act := jwt.NewActivationClaims(targetID)
			act.Name = "exp"
			act.ImportSubject = "foo.>"
			act.ImportType = jwt.Stream
			act.IssuerAccount = aID
			actTok, err := act.Encode(askp)
			require.NoError(t, err)

			gotAct, err := s.DecodeActivationClaims(actTok, "A")
			require.NoError(t, err)
			require.Equal(t, targetID, gotAct.Subject)
		})
	}
}

func TestPQ_StoreRotatedPrincipalAndDowngradeRatchet(t *testing.T) {
	KeyStorePath = t.TempDir()
	storeDir := t.TempDir()

	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	oID, err := okp.ID()
	require.NoError(t, err)

	s, err := CreateStore("OPROT", storeDir, &NamedKey{Name: "OPROT", KP: okp})
	require.NoError(t, err)
	ks := NewKeyStore("OPROT")
	_, err = ks.Store(okp)
	require.NoError(t, err)

	// Start with classical Ed25519 account A_old
	oldAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgEd25519)
	require.NoError(t, err)
	oldID, err := oldAccKP.ID()
	require.NoError(t, err)
	_, err = ks.Store(oldAccKP)
	require.NoError(t, err)

	ac := jwt.NewAccountClaims(oldID)
	ac.Name = "MIG"
	acTok, err := ac.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(acTok)))

	// Upgrade principal key A_old -> P1 via SetPrincipal (retaining A_old in SigningKeys).
	p1KP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	p1ID, err := p1KP.ID()
	require.NoError(t, err)
	p1Pub, err := p1KP.PublicKey()
	require.NoError(t, err)
	_, err = ks.Store(p1KP)
	require.NoError(t, err)

	nextAC := jwt.NewAccountClaims(oldID)
	nextAC.Name = "MIG"
	require.NoError(t, nextAC.SetPrincipal(p1Pub))
	nextAC.SigningKeys.Add(oldID)
	nextTok, err := nextAC.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(nextTok)))
	_ = oID
	_ = oldAccKP

	// Context.GetAccountKeys returns active PrincipalID (P1) first, and ResolveKey resolves P1!
	ctx, err := s.GetContext()
	require.NoError(t, err)
	ctx.Account.Name = "MIG"
	ctx.Account.PublicKey = oldID

	accKeys, err := ctx.GetAccountKeys("MIG")
	require.NoError(t, err)
	require.GreaterOrEqual(t, len(accKeys), 2)
	require.Equal(t, p1ID, accKeys[0])
	require.Contains(t, accKeys, oldID)

	resolvedKP, err := ctx.ResolveKey("", nkeys.PrefixByteAccount)
	require.NoError(t, err)
	require.True(t, Match(p1ID, resolvedKP))

	// User signed by P1 with IssuerAccount = oldID stores and reads cleanly
	ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	uPub, err := ukp.PublicKey()
	require.NoError(t, err)
	uc := jwt.NewUserClaims(uPub)
	uc.Name = "UP1"
	uc.IssuerAccount = oldID
	uTok, err := uc.Encode(p1KP)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(uTok)))

	gotUC, err := s.ReadUserClaim("MIG", "UP1")
	require.NoError(t, err)
	require.Equal(t, p1ID, gotUC.Issuer)
	require.Equal(t, oldID, gotUC.IssuerAccount)

	// Operator-signed classical rollback (PublicKey == "") is accepted.
	rollbackAC := jwt.NewAccountClaims(oldID)
	rollbackAC.Name = "MIG"
	rollbackTok, err := rollbackAC.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(rollbackTok)))
	gotBack, err := s.ReadAccountClaim("MIG")
	require.NoError(t, err)
	require.Equal(t, "", gotBack.PublicKey)
}

func TestPQ_StoreCoverageEdgeCases(t *testing.T) {
	KeyStorePath = t.TempDir()
	storeDir := t.TempDir()

	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	oID, _ := okp.ID()
	oPub, _ := okp.PublicKey()

	s, err := CreateStore("OPEDGE", storeDir, &NamedKey{Name: "OPEDGE", KP: okp})
	require.NoError(t, err)
	ks := NewKeyStore("OPEDGE")
	_, err = ks.Store(okp)
	require.NoError(t, err)

	oskp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	osPub, _ := oskp.PublicKey()
	oc, err := s.ReadOperatorClaim()
	require.NoError(t, err)
	oc.SigningKeys.Add(osPub)
	opTok, err := oc.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(opTok)))

	akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	aPub, _ := akp.PublicKey()
	aID, _ := akp.ID()
	ac := jwt.NewAccountClaims(aPub)
	ac.Name = "ACC"
	aTok, err := ac.Encode(oskp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(aTok)))

	ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	uPub, _ := ukp.PublicKey()
	uc := jwt.NewUserClaims(uPub)
	uc.Name = "USR"
	uTok, err := uc.Encode(akp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(uTok)))

	// Nil store edge cases
	var nilStore *Store
	_, ok := nilStore.ResolveIssuerKey(oID, "")
	require.False(t, ok)
	_, ok = s.ResolveIssuerKey("", "")
	require.False(t, ok)
	_, ok = s.resolveKeyFromAccount("", aID)
	require.False(t, ok)
	_, ok = s.resolveKeyFromAccount("NO_SUCH_ACC", aID)
	require.False(t, ok)
	_, ok = nilStore.resolveKeyFromAccounts(aID, "")
	require.False(t, ok)
	_, err = nilStore.DecodeOperatorClaims(opTok)
	require.NoError(t, err)

	// Type mismatch errors on Decode* helpers
	_, err = s.DecodeAccountClaims(opTok)
	require.Error(t, err)
	_, err = s.DecodeUserClaims(opTok, "")
	require.Error(t, err)
	_, err = s.DecodeActivationClaims(opTok, "")
	require.Error(t, err)

	// Context helpers
	ctx, err := s.GetContext()
	require.NoError(t, err)
	rootPK, err := s.GetRootPublicKey()
	require.NoError(t, err)
	require.Equal(t, oID, rootPK)

	opKeys, err := ctx.GetOperatorKeys()
	require.NoError(t, err)
	require.Len(t, opKeys, 2)

	accKeys, err := ctx.GetAccountKeys("ACC")
	require.NoError(t, err)
	require.Len(t, accKeys, 1)

	defAcc, err := s.LoadDefaultEntity(Accounts)
	require.NoError(t, err)
	require.Equal(t, "ACC", defAcc.Name)

	defUser := ctx.DefaultUser("ACC")
	require.NotNil(t, defUser)
	require.Equal(t, "USR", *defUser)

	defUC, err := ctx.DefaultUserClaim("ACC")
	require.NoError(t, err)
	require.Equal(t, "USR", defUC.Name)

	// Context.ResolveKey with canonical ID, full pubkey, empty default, and wrong prefix
	rkp, err := ctx.ResolveKey(oID, nkeys.PrefixByteOperator)
	require.NoError(t, err)
	require.NotNil(t, rkp)
	rkp, err = ctx.ResolveKey(oPub, nkeys.PrefixByteOperator)
	require.NoError(t, err)
	require.NotNil(t, rkp)
	_, err = ctx.ResolveKey(oID, nkeys.PrefixByteUser)
	require.Error(t, err)
	rkpEmpty, err := ctx.ResolveKey("", nkeys.PrefixByteOperator)
	require.NoError(t, err)
	require.True(t, Match(oID, rkpEmpty))

	// Key helpers edge cases
	require.Equal(t, "", CanonicalKeyID(""))
	require.False(t, IsKeyID(nkeys.PrefixByteOperator, ""))
	require.True(t, IsKeyID(nkeys.PrefixByteOperator, oID))
	require.True(t, IsKeyID(nkeys.PrefixByteAccount, aID))
	require.True(t, IsKeyID(nkeys.PrefixByteUser, uc.Subject))
	require.False(t, Match("", okp))
	require.False(t, Match(oID, nil))
	require.False(t, KeyPairTypeOk(nkeys.PrefixByteOperator, nil))
	require.False(t, KeyPairTypeOk(nkeys.PrefixByteAccount, okp))
	require.True(t, KeyPairTypeOk(nkeys.PrefixByteOperator, okp))
	kt, err := KeyType(okp)
	require.NoError(t, err)
	require.Equal(t, nkeys.PrefixByteOperator, kt)
	_, err = PubKeyType("not-a-valid-key")
	require.Error(t, err)
}

func TestStorePQ_DecodeStoreRawAndManagedHTTPGuards(t *testing.T) {
	KeyStorePath = t.TempDir()
	dir := t.TempDir()

	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	oPub, _ := okp.PublicKey()
	oID, _ := okp.ID()
	oc := jwt.NewOperatorClaims(oPub)
	oc.Name = "OP"
	oTok, err := oc.Encode(okp)
	require.NoError(t, err)

	s, err := CreateStore("OP", dir, &NamedKey{Name: "OP", KP: okp})
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(oTok)))

	// Create PQ account + rotated principal + activation + rotation claims.
	akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	aPub, _ := akp.PublicKey()
	aID, _ := akp.ID()
	ac := jwt.NewAccountClaims(aPub)
	ac.Name = "A"
	aTok, err := ac.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(aTok)))

	// DecodeActivationClaims & error paths.
	act := jwt.NewActivationClaims(aID)
	act.Name = "act1"
	act.ImportSubject = "foo.>"
	act.ImportType = jwt.Stream
	actTok, err := act.Encode(akp)
	require.NoError(t, err)
	decAct, err := s.DecodeActivationClaims(actTok, "A")
	require.NoError(t, err)
	require.Equal(t, "act1", decAct.Name)
	_, err = s.DecodeActivationClaims(aTok, "A")
	require.Error(t, err)

	_, err = s.DecodeOperatorClaims(aTok)
	require.Error(t, err)
	_, err = s.DecodeAccountClaims(oTok)
	require.Error(t, err)
	_, err = s.DecodeUserClaims(aTok, "A")
	require.Error(t, err)

	// Invalid claim names in StoreRaw (path traversal guard).
	badNameAC := jwt.NewAccountClaims(aPub)
	badNameAC.Name = ".."
	badNameTok, err := badNameAC.Encode(okp)
	require.NoError(t, err)
	require.Error(t, s.StoreRaw([]byte(badNameTok)))

	// Unknown-account PQ user triggers helpful "not in the store" error in ClaimType & StoreRaw.
	unkAccKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	unkAccID, _ := unkAccKP.ID()
	unkUKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	unkUPub, _ := unkUKP.PublicKey()
	unkUC := jwt.NewUserClaims(unkUPub)
	unkUC.Name = "u_orphan"
	unkUC.IssuerAccount = unkAccID
	unkUTok, err := unkUC.Encode(unkAccKP)
	require.NoError(t, err)
	_, err = s.ClaimType([]byte(unkUTok))
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not in the store")
	err = s.StoreRaw([]byte(unkUTok))
	require.Error(t, err)
	require.Contains(t, err.Error(), "is not in the store")

	// HTTP PullAccount / PushAccount and managed StoreClaim verification paths.
	var pullStatus int
	var pullBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("accepted"))
			return
		}
		w.WriteHeader(pullStatus)
		_, _ = w.Write(pullBody)
	}))
	defer srv.Close()

	pullStatus = http.StatusOK
	pullBody = []byte(aTok)
	st, err := PullAccount(srv.URL + "/accounts/" + aID)
	require.NoError(t, err)
	require.Equal(t, OK, st.Code())

	pullStatus = http.StatusNotFound
	_, err = PullAccount(srv.URL + "/accounts/" + aID)
	require.Error(t, err)

	st, err = PushAccount(srv.URL+"/accounts/"+aID, []byte(aTok))
	require.NoError(t, err)
	require.Equal(t, OK, st.Code())

	// Managed store: StoreClaim rejects subject mismatch and non-operator-signed pulled JWTs.
	mDir := t.TempDir()
	moc := jwt.NewOperatorClaims(oPub)
	moc.Name = "MOP"
	moc.AccountServerURL = srv.URL
	moTok, err := moc.Encode(okp)
	require.NoError(t, err)
	ms, err := CreateStore("MOP", mDir, &NamedKey{Name: "MOP"})
	require.NoError(t, err)
	require.NoError(t, ms.StoreRaw([]byte(moTok)))
	require.True(t, ms.IsManaged())

	selfAccTok, err := ac.Encode(akp)
	require.NoError(t, err)

	// 1) Server returns a valid operator-signed JWT for A -> succeeds.
	pullStatus = http.StatusOK
	pullBody = []byte(aTok)
	_, err = ms.StoreClaim([]byte(selfAccTok))
	require.NoError(t, err)

	// 2) Server returns self-signed (not operator-signed) JWT -> rejected!
	pullBody = []byte(selfAccTok)
	_, err = ms.StoreClaim([]byte(selfAccTok))
	require.Error(t, err)
	require.Contains(t, err.Error(), "not signed by operator")

	// 3) Server returns a different account's JWT -> subject mismatch rejected!
	otherKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	otherPub, _ := otherKP.PublicKey()
	otherAC := jwt.NewAccountClaims(otherPub)
	otherAC.Name = "OTHER"
	otherTok, err := otherAC.Encode(okp)
	require.NoError(t, err)
	pullBody = []byte(otherTok)
	_, err = ms.StoreClaim([]byte(selfAccTok))
	require.Error(t, err)
	require.Contains(t, err.Error(), "does not match pushed account")

	// 4) Server pull returns 404 -> falls back to storing self-signed with warning.
	pullStatus = http.StatusNotFound
	rep, err := ms.StoreClaim([]byte(selfAccTok))
	require.NoError(t, err)
	require.NotNil(t, rep)
	require.Equal(t, oID, moc.Subject)

	// KeyStore and ResolveKey helper edge cases for PQ keys.
	ks := NewKeyStore("OP")
	_, err = ks.Store(akp)
	require.NoError(t, err)
	require.True(t, ks.HasPrivateKey(aID))
	require.False(t, ks.HasPrivateKey("APQ2NOTFOUND"))
	gotPub, err := ks.GetPublicKey(aID)
	require.NoError(t, err)
	require.Equal(t, aPub, gotPub)
	_, err = ks.GetPublicKey("APQ2NOTFOUND")
	require.Error(t, err)
	gotSeed, err := ks.GetSeed(aID)
	require.NoError(t, err)
	require.NotEmpty(t, gotSeed)
	_, err = ks.GetSeed("APQ2NOTFOUND")
	require.Error(t, err)

	rkSeed, err := ResolveKey(gotSeed)
	require.NoError(t, err)
	require.True(t, Match(aID, rkSeed))
	rkPub, err := ResolveKey(aPub)
	require.NoError(t, err)
	require.True(t, Match(aID, rkPub))
	seedPath := filepath.Join(dir, "acc.nk")
	require.NoError(t, os.WriteFile(seedPath, []byte(gotSeed), 0600))
	rkFile, err := ResolveKey(seedPath)
	require.NoError(t, err)
	require.True(t, Match(aID, rkFile))
	require.NoError(t, ks.Remove(aID))
	require.False(t, ks.HasPrivateKey(aID))
}

func TestPQ_StoreClaimCache(t *testing.T) {
	KeyStorePath = t.TempDir()

	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	s, err := CreateStore("OP", t.TempDir(), &NamedKey{Name: "OP", KP: okp})
	require.NoError(t, err)

	akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	aPub, err := akp.PublicKey()
	require.NoError(t, err)
	ac := jwt.NewAccountClaims(aPub)
	ac.Name = "A"
	accTok, err := ac.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(accTok)))

	// Files that did not change give the same claims.
	oc1, err := s.cachedOperatorClaim()
	require.NoError(t, err)
	oc2, err := s.cachedOperatorClaim()
	require.NoError(t, err)
	require.Same(t, oc1, oc2)
	ac1, err := s.cachedAccountClaim("A")
	require.NoError(t, err)
	ac2, err := s.cachedAccountClaim("A")
	require.NoError(t, err)
	require.Same(t, ac1, ac2)

	// The public readers return claims that the caller can change.
	pubOC, err := s.ReadOperatorClaim()
	require.NoError(t, err)
	require.NotSame(t, oc1, pubOC)
	pubAC, err := s.ReadAccountClaim("A")
	require.NoError(t, err)
	require.NotSame(t, ac1, pubAC)

	// An account file that changed gives new claims.
	ac.Description = "changed"
	accTok, err = ac.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(accTok)))
	ac3, err := s.cachedAccountClaim("A")
	require.NoError(t, err)
	require.NotSame(t, ac1, ac3)
	require.Equal(t, "changed", ac3.Description)

	// An operator file that changed gives new operator claims, and the cached
	// accounts are not valid with the new operator.
	pubOC.Tags.Add("changed")
	opTok, err := pubOC.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(opTok)))
	oc3, err := s.cachedOperatorClaim()
	require.NoError(t, err)
	require.NotSame(t, oc1, oc3)
	require.True(t, oc3.Tags.Contains("changed"))
	ac4, err := s.cachedAccountClaim("A")
	require.NoError(t, err)
	require.NotSame(t, ac3, ac4)

	// An account that does not verify is an error each time.
	other, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	badTok, err := ac.Encode(other)
	require.NoError(t, err)
	require.NoError(t, s.Write([]byte(badTok), Accounts, "A", JwtName("A")))
	_, err = s.cachedAccountClaim("A")
	require.Error(t, err)
	_, err = s.cachedAccountClaim("A")
	require.Error(t, err)

	_, err = s.cachedAccountClaim("missing")
	require.Error(t, err)
}
