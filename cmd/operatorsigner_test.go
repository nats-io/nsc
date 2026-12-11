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

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

const notSelfSigned = "not by the operator identity key"

// operatorJWTs returns an operator JWT with a signing key signed by the
// operator identity key, and the same claims signed by the signing key
func operatorJWTs(t *testing.T, alg nkeys.Alg) (string, string) {
	t.Helper()
	okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
	require.NoError(t, err)
	sk, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
	require.NoError(t, err)
	opk, err := okp.PublicKey()
	require.NoError(t, err)
	spk, err := sk.PublicKey()
	require.NoError(t, err)
	oc := jwt.NewOperatorClaims(opk)
	oc.Name = "O"
	oc.SigningKeys.Add(spk)
	self, err := oc.Encode(okp)
	require.NoError(t, err)
	bySK, err := oc.Encode(sk)
	require.NoError(t, err)
	return self, bySK
}

var operatorAlgs = []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44}

func Test_ValidateWarnsOperatorNotSelfSigned(t *testing.T) {
	for _, alg := range operatorAlgs {
		for _, bySK := range []bool{false, true} {
			name := alg.String() + "/self-signed"
			if bySK {
				name = alg.String() + "/signing-key"
			}
			t.Run(name, func(t *testing.T) {
				self, tok := operatorJWTs(t, alg)
				ts := NewTestStoreWithOperatorJWT(t, self)
				defer ts.Done(t)
				if !bySK {
					tok = self
				}
				require.NoError(t, ts.Store.StoreRaw([]byte(tok)))

				out, err := ExecuteCmd(createValidateCommand())
				require.NoError(t, err)
				require.Equal(t, bySK, strings.Contains(out.Out+out.Err, notSelfSigned), out.Out+out.Err)

				// the same in a file
				fp := filepath.Join(ts.Dir, "operator.jwt")
				require.NoError(t, os.WriteFile(fp, []byte(tok), 0600))
				out, err = ExecuteCmd(createValidateCommand(), "--file", fp)
				require.NoError(t, err)
				require.Equal(t, bySK, strings.Contains(out.Out+out.Err, notSelfSigned), out.Out+out.Err)
			})
		}
	}
}

func Test_PullWarnsOperatorNotSelfSigned(t *testing.T) {
	for _, alg := range operatorAlgs {
		t.Run(alg.String(), func(t *testing.T) {
			okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			as, m := RunTestAccountServerWithOperatorKP(t, okp, TasOpts{Vers: 2})
			defer as.Close()
			ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
			defer ts.Done(t)

			// the server returns the operator signed by a signing key it lists
			oc, err := ts.Store.ReadOperatorClaim()
			require.NoError(t, err)
			sk, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			spk, err := sk.PublicKey()
			require.NoError(t, err)
			opk, err := okp.PublicKey()
			require.NoError(t, err)
			remote := jwt.NewOperatorClaims(opk)
			remote.Name = oc.Name
			remote.SigningKeys = oc.SigningKeys
			remote.SigningKeys.Add(spk)
			remote.AccountServerURL = oc.AccountServerURL
			remote.Tags.Add("pulled")
			rt, err := remote.Encode(sk)
			require.NoError(t, err)
			m["operator"] = []byte(rt)

			out, err := ExecuteCmd(createPullCmd(), "--all", "--overwrite-newer")
			require.NoError(t, err, out.Out+out.Err)
			require.Contains(t, out.Out+out.Err, notSelfSigned)
			local, err := ts.Store.ReadOperatorClaim()
			require.NoError(t, err)
			require.True(t, local.Tags.Contains("pulled"))
		})
	}
}
