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
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/stretchr/testify/require"
)

func Test_LoadCommandPQAndClassical(t *testing.T) {
	for _, alg := range []nkeys.Alg{nkeys.AlgMLDSA44, nkeys.AlgEd25519} {
		t.Run(alg.String(), func(t *testing.T) {
			ts := NewEmptyStore(t)
			defer ts.Done(t)

			okp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			opPub, err := okp.PublicKey()
			require.NoError(t, err)

			akp, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
			require.NoError(t, err)
			aPub, err := akp.PublicKey()
			require.NoError(t, err)
			aID, err := akp.ID()
			require.NoError(t, err)
			aSeed, err := akp.Seed()
			require.NoError(t, err)

			var opJWT, accJWT string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/jwt/v1/operator":
					_, _ = w.Write([]byte(opJWT))
				case "/jwt/v1/accounts/" + aID:
					_, _ = w.Write([]byte(accJWT))
				default:
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			oc := jwt.NewOperatorClaims(opPub)
			oc.Name = "LOADOP"
			oc.AccountServerURL = srv.URL + "/jwt/v1"
			opJWT, err = oc.Encode(okp)
			require.NoError(t, err)

			ac := jwt.NewAccountClaims(aPub)
			ac.Name = "LOADACC"
			accJWT, err = ac.Encode(okp)
			require.NoError(t, err)

			// Run nsc load via LoadParams with --url and --seed (plus operatorName set via custom profile/direct path).
			// First verify missing URL error path.
			_, err = ExecuteCmd(createLoadCmd())
			require.Error(t, err)
			require.Contains(t, err.Error(), "missing account server URL")

			// Verify unknown profile operator error path.
			_, err = ExecuteCmd(createLoadCmd(), "--profile", "nsc://does-not-exist-op?secret="+string(aSeed))
			require.Error(t, err)

			// Exercise LoadParams end-to-end with a valid operatorName + URL + account seed.
			lp := &LoadParams{
				operatorName:     "LOADOP",
				accountServerURL: srv.URL + "/jwt/v1/operator",
				accountSeed:      string(aSeed),
				username:         "appuser",
			}
			require.NoError(t, lp.setupHomeDir())
			require.NoError(t, lp.addOperator())
			require.NoError(t, GetConfig().SetOperator("LOADOP"))

			cmd := createLoadCmd()
			ctx, err := NewActx(cmd, nil)
			require.NoError(t, err)
			require.NoError(t, lp.SetDefaults(ctx))
			require.NoError(t, lp.PreInteractive(ctx))
			require.NoError(t, lp.Load(ctx))
			require.NoError(t, lp.PostInteractive(ctx))
			require.NoError(t, lp.Validate(ctx))

			st, err := lp.Run(ctx)
			require.NoError(t, err)
			require.NotNil(t, st)
			require.FileExists(t, lp.userCreds)

			// Re-running addOperator for same operator succeeds (idempotent), and re-running Run reuses existing user creds!
			require.NoError(t, lp.addOperator())
			st2, err := lp.Run(ctx)
			require.NoError(t, err)
			require.NotNil(t, st2)

			// Verify loaded account & user in store match the expected algorithm.
			s, err := GetConfig().LoadStore("LOADOP")
			require.NoError(t, err)
			gotAC, err := s.ReadAccountClaim("LOADACC")
			require.NoError(t, err)
			require.Equal(t, aID, gotAC.Subject)
			gotUC, err := s.ReadUserClaim("LOADACC", "appuser")
			require.NoError(t, err)
			require.Equal(t, alg, nkeys.Algorithm(gotUC.Subject))

			// Non-account seed rejected in addAccount.
			lpBadSeed := *lp
			lpBadSeed.accountSeed = "SUNOTACCOUNT"
			err = lpBadSeed.addAccount(ctx)
			require.Error(t, err)
			require.Contains(t, err.Error(), "expected account seed")

			// Different operator with same name rejected in addOperator.
			otherOKP, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			otherPub, _ := otherOKP.PublicKey()
			otherOC := jwt.NewOperatorClaims(otherPub)
			otherOC.Name = "LOADOP"
			otherOC.AccountServerURL = srv.URL + "/jwt/v1"
			opJWT, err = otherOC.Encode(otherOKP)
			require.NoError(t, err)
			err = lp.addOperator()
			require.Error(t, err)
			require.Contains(t, err.Error(), "different operator")
		})
	}
}
