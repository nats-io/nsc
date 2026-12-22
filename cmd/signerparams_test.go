// Copyright 2018-2025 The NATS Authors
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
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/nats-io/nsc/v2/cmd/store"

	"github.com/nats-io/nkeys"

	"github.com/mitchellh/go-homedir"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

func createSignerCmd(kind nkeys.PrefixByte, allowManaged bool, expected nkeys.KeyPair) *cobra.Command {
	params := signerParamsTest{kind: kind, allowManaged: allowManaged, expected: expected}
	cmd := &cobra.Command{
		Use: "sp",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := RunAction(cmd, args, &params); err != nil {
				return err
			}
			return nil
		},
	}
	HoistRootFlags(cmd)
	return cmd
}

type signerParamsTest struct {
	expected     nkeys.KeyPair
	kind         nkeys.PrefixByte
	allowManaged bool
	sp           SignerParams
}

func (a *signerParamsTest) SetDefaults(ctx ActionCtx) error {
	a.sp.SetDefaults(a.kind, a.allowManaged, ctx)
	return nil
}

func (a *signerParamsTest) PreInteractive(ctx ActionCtx) error {
	return a.sp.Edit(ctx)
}

func (a *signerParamsTest) Load(ctx ActionCtx) error {
	return nil
}

func (a *signerParamsTest) PostInteractive(ctx ActionCtx) error {
	return nil
}

func (a *signerParamsTest) Validate(ctx ActionCtx) error {
	return a.sp.Resolve(ctx)
}

func (a *signerParamsTest) Run(ctx ActionCtx) (store.Status, error) {
	if a.expected == nil && a.sp.signerKP != nil {
		d, _ := a.sp.signerKP.Seed()
		return nil, fmt.Errorf("no key expected - found %q", string(d))
	}
	if a.expected != nil && a.sp.signerKP == nil {
		return nil, fmt.Errorf("expected key - none found")
	}
	return nil, nil
}

func Test_SignerParams(t *testing.T) {
	ts := NewTestStore(t, "test")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	akp := ts.GetAccountKey(t, "A")
	require.NotNil(t, akp)

	tests := CmdTests{
		{createSignerCmd(nkeys.PrefixByteOperator, false, ts.OperatorKey), []string{"sp"}, nil, nil, false},
		{createSignerCmd(nkeys.PrefixByteAccount, false, akp), []string{"sp"}, nil, nil, false},
	}

	tests.Run(t, "root")
}

func Test_ManagedSignerParams(t *testing.T) {
	as, m := RunTestAccountServer(t)
	defer as.Close()

	ts := NewTestStoreWithOperatorJWT(t, string(m["operator"]))
	defer ts.Done(t)

	require.True(t, ts.Store.IsManaged())
	require.Nil(t, ts.OperatorKey)

	ts.AddAccount(t, "A")
	akp := ts.GetAccountKey(t, "A")
	require.NotNil(t, akp)

	tests := CmdTests{
		{createSignerCmd(nkeys.PrefixByteOperator, true, akp), []string{"sp"}, nil, nil, false},
	}

	tests.Run(t, "root")
}

func Test_SignerOperator(t *testing.T) {
	ts := NewTestStore(t, "test")
	defer ts.Done(t)

	dest := filepath.Join(ts.Dir, filepath.Base(ts.OperatorKeyPath))
	require.NoError(t, os.Rename(ts.OperatorKeyPath, dest))
	require.FileExists(t, dest)

	tests := CmdTests{
		{createSignerCmd(nkeys.PrefixByteOperator, false, nil), []string{"sp"}, nil, nil, true},
		{createSignerCmd(nkeys.PrefixByteOperator, false, ts.OperatorKey), []string{"sp", "-K", dest}, nil, nil, false},
	}

	tests.Run(t, "root")
}

func Test_SignerParamsSameDir(t *testing.T) {
	ts := NewTestStore(t, "test")
	defer ts.Done(t)

	dest := filepath.Join(ts.Dir, filepath.Base(ts.OperatorKeyPath))
	require.NoError(t, os.Rename(ts.OperatorKeyPath, dest))
	require.FileExists(t, dest)

	cwd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(ts.Dir))
	_, err = ExecuteCmd(createSignerCmd(nkeys.PrefixByteOperator, false, ts.OperatorKey), []string{"-K", filepath.Base(dest)}...)
	require.NoError(t, os.Chdir(cwd))
	require.NoError(t, err)
}

func Test_SignerParamsRelativePath(t *testing.T) {
	ts := NewTestStore(t, "test")
	defer ts.Done(t)

	dest := filepath.Join(ts.Dir, filepath.Base(ts.OperatorKeyPath))
	require.NoError(t, os.Rename(ts.OperatorKeyPath, dest))
	require.FileExists(t, dest)

	cwd, err := os.Getwd()
	require.NoError(t, err)
	require.NoError(t, os.Chdir(ts.StoreDir))
	_, err = ExecuteCmd(createSignerCmd(nkeys.PrefixByteOperator, false, ts.OperatorKey), []string{"-K", filepath.Join("../", filepath.Base(dest))}...)
	require.NoError(t, os.Chdir(cwd))
	require.NoError(t, err)
}

func Test_SignerParamsPathNotFound(t *testing.T) {
	ts := NewTestStore(t, "test")
	defer ts.Done(t)

	require.NoError(t, os.Remove(ts.OperatorKeyPath))
	_, err := ExecuteCmd(createSignerCmd(nkeys.PrefixByteOperator, false, nil), []string{"-K", ts.OperatorKeyPath}...)
	require.Error(t, err)
	require.Contains(t, err.Error(), "unable to resolve any of the following signing keys in the keystore")
}

func Test_SignerParamsHomePath(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	home, err := homedir.Dir()
	require.NoError(t, err)

	// yeap not going to remove it
	tmpdir := filepath.Join(home, ".nsc_unit_test")
	require.NoError(t, MaybeMakeDir(tmpdir))

	fn := filepath.Join(tmpdir, filepath.Base(ts.OperatorKeyPath))
	require.NoError(t, os.Rename(ts.OperatorKeyPath, fn))
	require.FileExists(t, fn)

	defer func() {
		if err := os.Remove(fn); err != nil {
			t.Fatal(err)
		}
	}()

	tfn := AbbrevHomePaths(fn)
	require.Equal(t, "~", tfn[:1])
	_, err = ExecuteCmd(createSignerCmd(nkeys.PrefixByteOperator, false, ts.OperatorKey), []string{"-K", tfn}...)
	require.NoError(t, err)
}

func Test_SignerParamsSeed(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "A")
	s, pk, _ := CreateAccountKey(t)

	out, err := ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), []string{"--name", "a", "-K", string(s)}...)
	require.Error(t, err)
	require.Contains(t, out.Err, "is not an authorized signer for account")

	_, err = ExecuteCmd(createEditAccount(), []string{"--sk", pk}...)
	require.NoError(t, err)

	_, err = ExecuteCmd(HoistRootFlags(CreateAddUserCmd()), []string{"--name", "a", "-K", string(s)}...)
	require.NoError(t, err)
}

func Test_SetSignerRejectedLeavesSignerUnset(t *testing.T) {
	akp, err := nkeys.CreateAccount(nkeys.AlgEd25519)
	require.NoError(t, err)
	okp, err := nkeys.CreateOperator(nkeys.AlgEd25519)
	require.NoError(t, err)

	// only operator keys can sign: an account key is rejected and not kept
	p := SignerParams{kind: []nkeys.PrefixByte{nkeys.PrefixByteOperator}}
	require.Error(t, p.setSigner(akp))
	require.Nil(t, p.signerKP)

	require.NoError(t, p.setSigner(okp))
	require.Equal(t, okp, p.signerKP)

	// a rejected key doesn't replace a signer already set either
	require.Error(t, p.setSigner(akp))
	require.Equal(t, okp, p.signerKP)

	// with no kinds, any key is accepted
	anyKind := SignerParams{}
	require.NoError(t, anyKind.setSigner(akp))
	require.Equal(t, akp, anyKind.signerKP)
}
