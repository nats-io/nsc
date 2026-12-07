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
	"os"
	"path/filepath"
	"testing"
	"time"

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
	}
	if !fips.Enforced() {
		cases = append(cases,
			struct {
				name   string
				prefix nkeys.PrefixByte
				alg    nkeys.Alg
				idLen  int
			}{"x25519-curve", nkeys.PrefixByteCurve, nkeys.AlgX25519, 56},
			struct {
				name   string
				prefix nkeys.PrefixByte
				alg    nkeys.Alg
				idLen  int
			}{"xwing-curve", nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44, 60},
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

func TestPQ_StoreDecodeChainAndPredecessors(t *testing.T) {
	KeyStorePath = t.TempDir()
	storeDir := t.TempDir()

	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
		t.Run(alg.String(), func(t *testing.T) {
			opName := "OP_" + alg.String()
			okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)

			s, err := CreateStore(opName, storeDir, &NamedKey{Name: opName, KP: okp})
			require.NoError(t, err)

			// Operator signing key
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

			// Account signed by operator signing key
			akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			aPub, err := akp.PublicKey()
			require.NoError(t, err)
			askp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			asPub, err := askp.PublicKey()
			require.NoError(t, err)

			ac := jwt.NewAccountClaims(aPub)
			ac.Name = "A"
			ac.SigningKeys.Add(asPub)
			aTok, err := ac.Encode(oskp)
			require.NoError(t, err)
			require.NoError(t, s.StoreRaw([]byte(aTok)))

			readAC, err := s.ReadAccountClaim("A")
			require.NoError(t, err)
			require.Equal(t, ac.Subject, readAC.Subject)

			// User signed by account signing key
			ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, alg)
			require.NoError(t, err)
			uPub, err := ukp.PublicKey()
			require.NoError(t, err)
			uc := jwt.NewUserClaims(uPub)
			uc.Name = "U"
			uc.IssuerAccount = readAC.Subject
			uTok, err := uc.Encode(askp)
			require.NoError(t, err)
			require.NoError(t, s.StoreRaw([]byte(uTok)))

			readUC, err := s.ReadUserClaim("A", "U")
			require.NoError(t, err)
			require.Equal(t, uc.Subject, readUC.Subject)

			// Activation signed by account signing key
			act := jwt.NewActivationClaims(readAC.Subject)
			act.Name = "exp"
			act.ImportSubject = "foo.>"
			act.ImportType = jwt.Stream
			act.IssuerAccount = readAC.Subject
			actTok, err := act.Encode(askp)
			require.NoError(t, err)

			readAct, err := s.DecodeActivationClaims(actTok, "A")
			require.NoError(t, err)
			require.Equal(t, "exp", readAct.Name)

			// Unknown issuer user fails with clear error
			strangerAcc, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			badUC := jwt.NewUserClaims(uPub)
			badUC.Name = "BAD"
			badTok, err := badUC.Encode(strangerAcc)
			require.NoError(t, err)
			err = s.StoreRaw([]byte(badTok))
			require.Error(t, err)
			require.Contains(t, err.Error(), "is not in the store")
		})
	}
}

func TestPQ_StoreDecodePredecessorSignedUser(t *testing.T) {
	KeyStorePath = t.TempDir()
	storeDir := t.TempDir()

	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	s, err := CreateStore("ROLL", storeDir, &NamedKey{Name: "ROLL", KP: okp})
	require.NoError(t, err)
	oc, err := s.ReadOperatorClaim()
	require.NoError(t, err)

	// Old PQ account key + new ML-DSA-65 account key
	oldAKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	oldID, err := oldAKP.ID()
	require.NoError(t, err)

	newAKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA65)
	require.NoError(t, err)
	newID, err := newAKP.ID()
	require.NoError(t, err)
	newPub, err := newAKP.PublicKey()
	require.NoError(t, err)

	// User signed by old account key BEFORE rollover (old key NOT in SigningKeys, ONLY in Predecessors!)
	ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	uPub, err := ukp.PublicKey()
	require.NoError(t, err)
	uc := jwt.NewUserClaims(uPub)
	uc.Name = "U_OLD"
	uTok, err := uc.Encode(oldAKP)
	require.NoError(t, err)

	// Build rolled account with Predecessors (without old key in SigningKeys)
	sc := jwt.NewSuccessionClaims(newID)
	sc.Audience = oc.Subject
	sc.Expires = time.Now().Add(24 * time.Hour).Unix()
	consentTok, err := sc.Encode(oldAKP)
	require.NoError(t, err)

	ac := jwt.NewAccountClaims(newPub)
	ac.Name = "A"
	ac.Predecessors = append(ac.Predecessors, jwt.AccountPredecessor{
		Account:  oldID,
		Token:    consentTok,
		LinkedAt: time.Now().Unix(),
	})
	aTok, err := ac.Encode(okp)
	require.NoError(t, err)
	require.NoError(t, s.StoreRaw([]byte(aTok)))

	// ResolveIssuerKey must find oldAKP's public key through Predecessors even without keystore.
	resolvedPub, ok := s.ResolveIssuerKey(oldID, "A")
	require.True(t, ok)
	oldPub, err := oldAKP.PublicKey()
	require.NoError(t, err)
	require.Equal(t, oldPub, resolvedPub)

	// DecodeUserClaims verifies the user signed by the predecessor key!
	decodedUC, err := s.DecodeUserClaims(uTok, "A")
	require.NoError(t, err)
	require.Equal(t, "U_OLD", decodedUC.Name)

	// Also ensure writing the user JWT on disk directly can be read via ReadUserClaim
	require.NoError(t, s.Write([]byte(uTok), Accounts, "A", Users, JwtName("U_OLD")))
	diskUC, err := s.ReadUserClaim("A", "U_OLD")
	require.NoError(t, err)
	require.Equal(t, uc.Subject, diskUC.Subject)

	// Ensure managed self-signed PQ account decodes cleanly
	managedDir := t.TempDir()
	ms, err := CreateStore("MANAGED", managedDir, &NamedKey{Name: "MANAGED"})
	require.NoError(t, err)
	selfAKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NoError(t, err)
	selfPub, err := selfAKP.PublicKey()
	require.NoError(t, err)
	selfAC := jwt.NewAccountClaims(selfPub)
	selfAC.Name = "SELF"
	selfTok, err := selfAC.Encode(selfAKP)
	require.NoError(t, err)
	require.NoError(t, ms.StoreRaw([]byte(selfTok)))
	gotSelf, err := ms.ReadAccountClaim("SELF")
	require.NoError(t, err)
	require.True(t, gotSelf.IsSelfSigned())
	require.Equal(t, selfAC.Subject, gotSelf.Subject)
	_ = os.RemoveAll(managedDir)
}
