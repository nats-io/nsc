// Copyright 2020-2025 The NATS Authors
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
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/stretchr/testify/require"
	"testing"
)

func Test_ReIssue(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	op1, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueOperatorCmd(), []string{}...)
	require.NoError(t, err)
	op2, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.NotEqual(t, op1.Subject, op2.Subject)
	require.Len(t, op1.SigningKeys, 0)
	// add testing account
	ts.AddAccount(t, "A")

	out, err := ExecuteCmd(createReIssueOperatorCmd(), "--convert-to-signing-key")
	require.NoError(t, err)
	op3, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.NotEqual(t, op2.Subject, op3.Subject)
	require.Equal(
		t,
		"[ OK ] operator \"O\" successfully changed identity to: "+op3.Subject+"\n"+
			"[ OK ] old operator key \""+op2.Subject+"\" turned into signing key\n"+
			"all jobs succeeded\n",
		out.Out,
	)
	require.Len(t, op3.SigningKeys, 1)
	require.True(t, op3.HasSigningKey(op2.Subject))

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.True(t, op3.DidSign(ac))

	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--name", "O")
	require.NoError(t, err)
	op4, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.NotEqual(t, op3.Subject, op4.Subject)
	require.Len(t, op4.SigningKeys, 1)
	require.True(t, op4.HasSigningKey(op2.Subject))

	ac, err = ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.True(t, op4.DidSign(ac))
}

func Test_ReIssueWithKey(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	op1, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	// add testing account
	ts.AddAccount(t, "A")
	ac1, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.True(t, op1.DidSign(ac1))

	seed, pub, _ := CreateOperatorKey(t)

	cmd := createReIssueOperatorCmd()
	HoistRootFlags(cmd)
	out, err := ExecuteCmd(cmd, "-K", string(seed))
	require.NoError(t, err)
	op2, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	pubID := store.CanonicalKeyID(pub)
	require.NotEqual(t, op1.Subject, op2.Subject)
	require.Equal(t, pubID, op2.Subject)
	require.Equal(
		t,
		"[ OK ] operator \"O\" successfully changed identity to: "+pubID+"\n"+
			"[ OK ] account \"A\" re-signed\n"+
			"all jobs succeeded\n",
		out.Out,
	)

	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.True(t, op2.DidSign(ac))
}

func Test_ReIssueStrict(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)
	op1, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)

	// add testing account
	ts.AddAccount(t, "A")

	_, err = ExecuteCmd(createReIssueOperatorCmd(), []string{"--convert-to-signing-key"}...)
	require.NoError(t, err)
	op3, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	require.NotEqual(t, op1.Subject, op3.Subject)
	require.Len(t, op3.SigningKeys, 1)
	require.True(t, op3.HasSigningKey(op1.Subject))
	ac, err := ts.Store.ReadAccountClaim("A")
	require.NoError(t, err)
	require.True(t, op3.DidSign(ac))

	_, err = ExecuteCmd(createEditOperatorCmd(), []string{"--require-signing-keys"}...)
	require.NoError(t, err)
	_, err = ExecuteCmd(createReIssueOperatorCmd(), []string{"--convert-to-signing-key"}...)
	require.NoError(t, err)
}

func Test_ReIssueManagedStoreError(t *testing.T) {
	as, m := RunTestAccountServer(t)
	defer as.Close()

	ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
	defer ts.Done(t)

	_, err := ExecuteCmd(createReIssueOperatorCmd())
	require.Error(t, err)
	require.Equal(t, "reissue is only supported in non managed stores", err.Error())
}

func Test_ReIssueStrictWithoutSigningKeysError(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	// strict operator with no signing keys
	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	oc.StrictSigningKeyUsage = true
	token, err := oc.Encode(ts.OperatorKey)
	require.NoError(t, err)
	require.NoError(t, ts.Store.StoreRaw([]byte(token)))

	_, err = ExecuteCmd(createReIssueOperatorCmd(), "--convert-to-signing-key=false")
	require.Error(t, err)
	require.Equal(t, "reissue of strict operator is only supported with signing keys present", err.Error())
}
