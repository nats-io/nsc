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
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

// tamper puts the payload of other in tok, keeping the signature of tok, as a
// JWT that was changed after it was signed
func tamper(tok, other string) string {
	p, o := strings.Split(tok, "."), strings.Split(other, ".")
	return p[0] + "." + o[1] + "." + p[2]
}

func TestStoreRaw_UserSignature(t *testing.T) {
	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44} {
		t.Run(alg.String(), func(t *testing.T) {
			KeyStorePath = t.TempDir()
			okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			s, err := CreateStore("O", t.TempDir(), &NamedKey{Name: "O", KP: okp})
			require.NoError(t, err)

			akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			apk, err := akp.PublicKey()
			require.NoError(t, err)
			skp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			spk, err := skp.PublicKey()
			require.NoError(t, err)
			ac := jwt.NewAccountClaims(apk)
			ac.Name = "A"
			ac.SigningKeys.Add(spk)
			atok, err := ac.Encode(okp)
			require.NoError(t, err)
			require.NoError(t, s.StoreRaw([]byte(atok)))

			user := func(name string) string {
				ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, alg)
				require.NoError(t, err)
				upk, err := ukp.PublicKey()
				require.NoError(t, err)
				uc := jwt.NewUserClaims(upk)
				uc.Name = name
				uc.IssuerAccount = ac.Subject
				tok, err := uc.Encode(skp)
				require.NoError(t, err)
				return tok
			}

			// a user signed by a current signing key is stored
			require.NoError(t, s.StoreRaw([]byte(user("good"))))
			require.True(t, s.Has(Accounts, "A", Users, JwtName("good")))

			// a user changed after it was signed is refused
			bad := tamper(user("x"), user("bad"))
			require.ErrorContains(t, s.StoreRaw([]byte(bad)), "invalid jwt")
			require.False(t, s.Has(Accounts, "A", Users, JwtName("bad")))

			// a user signed by a key the account no longer has is stored, so a
			// store can be rebuilt; validate reports it
			old := user("old")
			ac.SigningKeys = jwt.SigningKeys{}
			atok, err = ac.Encode(okp)
			require.NoError(t, err)
			require.NoError(t, s.StoreRaw([]byte(atok)))
			require.NoError(t, s.StoreRaw([]byte(old)))
			require.True(t, s.Has(Accounts, "A", Users, JwtName("old")))

			// a user of an account that isn't in the store is refused
			bkp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			ukp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, alg)
			require.NoError(t, err)
			upk, err := ukp.PublicKey()
			require.NoError(t, err)
			uc := jwt.NewUserClaims(upk)
			uc.Name = "orphan"
			otok, err := uc.Encode(bkp)
			require.NoError(t, err)
			require.ErrorContains(t, s.StoreRaw([]byte(otok)), "is not in the store")
		})
	}
}
