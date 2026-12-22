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
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/internal/fips"
	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
)

// nscCommands maps a command path to its constructor. the commands are built
// directly rather than through the root command, like the other tests do, so the
// test store's directories are used.
var nscCommands = map[string]func() *cobra.Command{
	"add operator":         createAddOperatorCmd,
	"add account":          CreateAddAccountCmd,
	"add user":             CreateAddUserCmd,
	"add export":           createAddExportCmd,
	"add import":           createAddImportCmd,
	"edit operator":        createEditOperatorCmd,
	"edit account":         createEditAccount,
	"edit user":            createEditUserCmd,
	"edit signing-key":     createEditSkopedSkCmd,
	"edit authcallout":     createEditAuthorizationCallout,
	"generate activation":  createGenerateActivationCmd,
	"generate nkey":        createGenerateNKeyCmd,
	"revocations add-user": createRevokeUserCmd,
	"reissue account":      createReIssueAccountCmd,
	"env":                  createEnvCmd,
	"validate":             createValidateCommand,
	"backup":               createBackupCmd,
	"restore":              createRestoreCmd,
}

func nscExec(t *testing.T, args ...string) (CmdOutput, error) {
	t.Helper()
	for n := 2; n >= 1; n-- {
		if len(args) < n {
			continue
		}
		if f, ok := nscCommands[strings.Join(args[:n], " ")]; ok {
			return ExecuteCmd(f(), args[n:]...)
		}
	}
	t.Fatalf("unknown command %v", args)
	return CmdOutput{}, nil
}

func nscRun(t *testing.T, args ...string) CmdOutput {
	t.Helper()
	out, err := nscExec(t, args...)
	require.NoError(t, err, out.Out+out.Err)
	return out
}

func nscRunErr(t *testing.T, args ...string) error {
	t.Helper()
	_, err := nscExec(t, args...)
	require.Error(t, err)
	return err
}

// buildFullStore creates an operator with every kind of object nsc generates:
// operator and account signing keys, a scoped key, an xkey, users, an export,
// an activation import, a revocation and a rotated post-quantum account.
func buildFullStore(t *testing.T, alg string) *TestStore {
	ts := NewEmptyStore(t)
	nscRun(t, "add", "operator", "--name", "O", "--sys", "--alg", alg)
	nscRun(t, "edit", "operator", "--sk", "generate")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "edit", "account", "--name", "A", "--sk", "generate")
	nscRun(t, "edit", "signing-key", "--account", "A", "--sk", "generate", "--role", "workers", "--allow-pub", "jobs.>")
	nscRun(t, "add", "user", "--account", "A", "--name", "auth")
	ac, err := GetConfig().LoadStore("O")
	require.NoError(t, err)
	uc, err := ac.ReadUserClaim("A", "auth")
	require.NoError(t, err)
	// classical accounts get an x25519 xkey, which fips doesn't allow
	if alg != "ed25519" || !fips.Enforced() {
		nscRun(t, "edit", "authcallout", "--account", "A", "--curve", "generate", "--auth-user", uc.Subject)
	}
	nscRun(t, "add", "user", "--account", "A", "--name", "ua")
	nscRun(t, "add", "export", "--account", "A", "--name", "svc", "--subject", "svc.>", "--service", "--private")
	nscRun(t, "add", "account", "--name", "B", "--alg", "ed25519")
	nscRun(t, "edit", "account", "--name", "B", "--sk", "generate")
	nscRun(t, "add", "user", "--account", "B", "--name", "ub")
	bc, err := ac.ReadAccountClaim("B")
	require.NoError(t, err)
	act := filepath.Join(t.TempDir(), "act.jwt")
	nscRun(t, "generate", "activation", "--account", "A", "--subject", "svc.>", "--target-account", bc.Subject, "--output-file", act)
	nscRun(t, "add", "import", "--account", "B", "--token", act, "--name", "svc", "--local-subject", "svc.>")
	nscRun(t, "revocations", "add-user", "--account", "A", "--name", "ua")
	if alg != "ed25519" {
		nscRun(t, "reissue", "account", "--name", "B", "--convert-to-signing-key")
		nscRun(t, "add", "user", "--account", "B", "--name", "ub2")
	}
	return ts
}

// storeFiles returns relative path -> contents for every file under dir
func storeFiles(t *testing.T, dir string) map[string][]byte {
	t.Helper()
	m := map[string][]byte{}
	err := filepath.Walk(dir, func(fp string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(dir, fp)
		if err != nil {
			return err
		}
		d, err := os.ReadFile(fp)
		if err != nil {
			return err
		}
		m[rel] = d
		return nil
	})
	require.NoError(t, err)
	return m
}

// keyFiles maps each key file in a keystore to a hash of its contents, so a
// failed comparison never prints a seed
func keyFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	if _, err := os.Stat(filepath.Join(dir, store.KeysDir)); os.IsNotExist(err) {
		return m
	}
	for k, v := range storeFiles(t, filepath.Join(dir, store.KeysDir)) {
		if strings.HasSuffix(k, store.NKeyExtension) {
			sum := sha256.Sum256(v)
			m[k] = hex.EncodeToString(sum[:])
		}
	}
	return m
}

func requireSameStore(t *testing.T, src *TestStore, dst *TestStore) {
	t.Helper()
	require.Equal(t, storeFiles(t, src.StoreDir), storeFiles(t, dst.StoreDir))
	require.Equal(t, keyFiles(t, src.KeysDir), keyFiles(t, dst.KeysDir))
}

func readWorld(t *testing.T, fp string) *worldFile {
	t.Helper()
	d, err := os.ReadFile(fp)
	require.NoError(t, err)
	var f worldFile
	require.NoError(t, json.Unmarshal(d, &f))
	return &f
}

func writeWorld(t *testing.T, fp string, f *worldFile) string {
	t.Helper()
	require.NoError(t, writeWorldFile(fp, f))
	return fp
}

func refsByRole(refs []worldKeyRef) map[string]int {
	m := map[string]int{}
	for _, r := range refs {
		m[r.Role]++
	}
	return m
}

func Test_BackupRestoreRoundTrip(t *testing.T) {
	for _, alg := range []string{"mldsa44", "ed25519"} {
		t.Run(alg, func(t *testing.T) {
			src := buildFullStore(t, alg)
			defer src.Done(t)
			out := filepath.Join(t.TempDir(), "bk")
			nscRun(t, "backup", "--output", out)
			info, err := os.Stat(out + ".json")
			require.NoError(t, err)
			requireOwnerOnly(t, info)
			d, err := os.ReadFile(out + ".json")
			require.NoError(t, err)
			require.NotContains(t, string(d), src.Dir, "no absolute paths in the backup")

			dst := NewEmptyStore(t)
			defer dst.Done(t)
			nscRun(t, "restore", out+".json")
			requireSameStore(t, src, dst)
			nscRun(t, "env", "--operator", "O")
			nscRun(t, "validate", "--all-accounts")
		})
	}
}

// addAlgs gives every key in a backup file an "alg", the way backups from
// nsc v2.16.0 have one, spelled by spell, leaving the rest of the file byte
// for byte as written
func addAlgs(t *testing.T, fp string, spell func(nkeys.Alg) string) int {
	t.Helper()
	d, err := os.ReadFile(fp)
	require.NoError(t, err)
	n := 0
	re := regexp.MustCompile(`"id": "(\w+)",(\n\s*)("role"|"seed")`)
	d = re.ReplaceAllFunc(d, func(m []byte) []byte {
		g := re.FindSubmatch(m)
		alg := nkeys.Algorithm(string(g[1]))
		require.NotEqual(t, nkeys.AlgUnknown, alg, string(g[1]))
		n++
		return []byte(`"id": "` + string(g[1]) + `",` + string(g[2]) + `"alg": "` + spell(alg) + `",` + string(g[2]) + string(g[3]))
	})
	require.NoError(t, os.WriteFile(fp, d, 0600))
	return n
}

func Test_RestoreIgnoresAlg(t *testing.T) {
	// backups from nsc v2.16.0 name each key's algorithm, spelled the way the
	// nkeys of the day did (ml-dsa-44, xwing-ml-dsa-44); nkeys now spells them
	// ML-DSA-44 and X-Wing+ML-DSA-44. The key id already says what the key is,
	// so backups no longer write it and restore ignores it in either spelling
	spellings := map[string]map[nkeys.Alg]string{
		"lower": {
			nkeys.AlgEd25519:      "ed25519",
			nkeys.AlgMLDSA44:      "ml-dsa-44",
			nkeys.AlgMLDSA65:      "ml-dsa-65",
			nkeys.AlgMLDSA87:      "ml-dsa-87",
			nkeys.AlgX25519:       "x25519",
			nkeys.AlgXWingMLDSA44: "xwing-ml-dsa-44",
		},
		"official": {
			nkeys.AlgEd25519:      "Ed25519",
			nkeys.AlgMLDSA44:      "ML-DSA-44",
			nkeys.AlgMLDSA65:      "ML-DSA-65",
			nkeys.AlgMLDSA87:      "ML-DSA-87",
			nkeys.AlgX25519:       "X25519",
			nkeys.AlgXWingMLDSA44: "X-Wing+ML-DSA-44",
		},
	}
	for name, names := range spellings {
		t.Run(name, func(t *testing.T) {
			src := buildFullStore(t, "mldsa44")
			defer src.Done(t)
			bk := filepath.Join(t.TempDir(), "bk.json")
			nscRun(t, "backup", "--output", bk)
			d, err := os.ReadFile(bk)
			require.NoError(t, err)
			require.NotContains(t, string(d), `"alg"`)
			require.Contains(t, string(d), `"role": "xkey"`, "the backup has an xwing xkey")

			require.NotZero(t, addAlgs(t, bk, func(a nkeys.Alg) string { return names[a] }))
			d, err = os.ReadFile(bk)
			require.NoError(t, err)
			require.Contains(t, string(d), `"alg": "`+names[nkeys.AlgXWingMLDSA44]+`"`)

			dst := NewEmptyStore(t)
			defer dst.Done(t)
			nscRun(t, "restore", bk)
			requireSameStore(t, src, dst)
			nscRun(t, "validate", "--all-accounts")
		})
	}
}

func Test_BackupFormat(t *testing.T) {
	ts := buildFullStore(t, "mldsa44")
	defer ts.Done(t)
	dir := t.TempDir()
	nscRun(t, "backup", "--output", filepath.Join(dir, "a.json"))
	f := readWorld(t, filepath.Join(dir, "a.json"))

	require.Equal(t, "io.nats.nsc.v1", f.Type)
	require.Equal(t, []string{sectionStore, sectionKeys}, f.Contains)
	require.Empty(t, f.Inconsistencies)
	require.Equal(t, int64(1), f.Revision)
	require.Equal(t, "nsc", f.Generator.Tool)
	require.Equal(t, encryptionNone, f.Keys.Encryption)
	require.Equal(t, "O", f.Store.Context.Operator)

	require.Len(t, f.Store.Operators, 1)
	o := f.Store.Operators[0]
	require.Equal(t, "O", o.Name)
	require.NotZero(t, o.Iat)
	require.Equal(t, o.ID, o.Iss)
	require.NotEmpty(t, o.SystemAccount)
	require.Equal(t, map[string]int{roleIdentity: 1, roleSigning: 1}, refsByRole(o.Keys))
	require.NotNil(t, o.Nsc)
	require.Equal(t, "O", o.Nsc.Dir)

	accounts := map[string]worldAccount{}
	for _, a := range o.Accounts {
		accounts[a.Name] = a
		require.NotZero(t, a.Iat)
		require.NotEmpty(t, a.Iss)
		for _, r := range a.Keys {
			require.Empty(t, r.Availability)
		}
	}
	require.True(t, accounts["SYS"].SystemAccount)
	require.False(t, accounts["A"].SystemAccount)
	require.Equal(t, map[string]int{roleIdentity: 1, roleSigning: 1, roleScoped: 1, roleXKey: 1}, refsByRole(accounts["A"].Keys))

	// B was rotated: its id is the old ed25519 key, kept as a signing key
	b := accounts["B"]
	require.Equal(t, nkeys.AlgEd25519, nkeys.Algorithm(b.ID))
	require.Equal(t, map[string]int{roleIdentity: 1, roleSigning: 2}, refsByRole(b.Keys))
	for _, r := range b.Keys {
		switch {
		case r.Role == roleIdentity:
			require.NotEqual(t, b.ID, r.ID)
			require.Equal(t, nkeys.AlgMLDSA44, nkeys.Algorithm(r.ID))
			require.False(t, r.Subject)
		case r.ID == b.ID:
			require.True(t, r.Subject)
			require.True(t, r.PreviousIdentity)
		}
	}

	// each seed lists its operator
	for _, k := range f.Keys.Keys {
		require.NotEmpty(t, k.Seed)
		require.Equal(t, []string{o.ID}, k.Operators)
	}

	// output is deterministic: only the header changes between backups
	nscRun(t, "backup", "--output", filepath.Join(dir, "b"))
	f2 := readWorld(t, filepath.Join(dir, "b.json"))
	s1, err := json.Marshal(f.Store)
	require.NoError(t, err)
	s2, err := json.Marshal(f2.Store)
	require.NoError(t, err)
	require.Equal(t, string(s1), string(s2))
}

func Test_BackupNoKeys(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	dir := t.TempDir()
	out := filepath.Join(dir, "s.json")
	o := nscRun(t, "backup", "--no-keys", "--output", out)
	require.Contains(t, o.Out+o.Err, "keys omitted by request")
	info, err := os.Stat(out)
	require.NoError(t, err)
	requireOwnerOnly(t, info)
	d, err := os.ReadFile(out)
	require.NoError(t, err)
	require.NotContains(t, string(d), `"seed"`)
	f := readWorld(t, out)
	require.Equal(t, []string{sectionStore}, f.Contains)
	require.Nil(t, f.Keys)
	n := 0
	walkRefs(f.Store, func(_, _ string, ref worldKeyRef) {
		require.Equal(t, availabilityOmitted, ref.Availability)
		require.Empty(t, ref.Impact)
		n++
	})
	require.Equal(t, 3, n)

	err = nscRunErr(t, "backup", "--all", "--no-keys", "--not-referenced", "--output", filepath.Join(dir, "x"))
	require.Contains(t, err.Error(), "can't be used with --no-keys")

	// restore says the keys were left out on purpose
	dst := NewEmptyStore(t)
	defer dst.Done(t)
	o = nscRun(t, "restore", out)
	require.Contains(t, o.Out+o.Err, "keys were omitted by request")
	require.NotContains(t, o.Out+o.Err, "offline")
	require.Equal(t, storeFiles(t, src.StoreDir), storeFiles(t, dst.StoreDir))
	require.Empty(t, keyFiles(t, dst.KeysDir))
	err = nscRunErr(t, "restore", "--keys-only", out)
	require.Contains(t, err.Error(), "requires a backup with keys")
}

func Test_BackupNoKeysStillChecksKeystore(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	id := accountKeyID(t, "A")
	require.NoError(t, os.WriteFile(store.GetKeyPath(id), []byte("not a seed"), 0600))
	err := nscRunErr(t, "backup", "--no-keys", "--output", filepath.Join(t.TempDir(), "s"))
	require.Contains(t, err.Error(), "can't be used")
}

func Test_BackupOfflineKeys(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "edit", "operator", "--sk", "generate")
	nscRun(t, "add", "account", "--name", "A")
	s, err := GetConfig().LoadStore("O")
	require.NoError(t, err)
	oc, err := s.ReadOperatorClaim()
	require.NoError(t, err)
	ks := store.NewKeyStore("O")
	require.NoError(t, ks.Remove(oc.Subject))

	// a missing key is a warning, not a refusal
	out := filepath.Join(t.TempDir(), "bk")
	o := nscRun(t, "backup", "--output", out)
	require.Contains(t, o.Out+o.Err, oc.Subject)
	require.Contains(t, o.Out+o.Err, "operator O identity key (offline)")
	require.Contains(t, o.Out+o.Err, "nsc reissue operator")
	f := readWorld(t, out+".json")
	require.Empty(t, f.Inconsistencies)
	var found bool
	for _, r := range f.Store.Operators[0].Keys {
		if r.ID == oc.Subject {
			found = true
			require.Equal(t, availabilityOffline, r.Availability)
			require.Contains(t, r.Impact, "signing keys")
		} else {
			require.Empty(t, r.Availability)
		}
	}
	require.True(t, found)

	dst := NewEmptyStore(t)
	defer dst.Done(t)
	o = nscRun(t, "restore", out+".json")
	require.Contains(t, o.Out+o.Err, oc.Subject+" is offline and not in the backup")
	require.Contains(t, o.Out+o.Err, "nsc import keys")
}

func Test_BackupAllAndNotReferenced(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "operator", "--name", "P", "--alg", "ed25519")
	nscRun(t, "add", "account", "--name", "PA")
	nscRun(t, "generate", "nkey", "--account", "--store")

	dir := t.TempDir()
	err := nscRunErr(t, "backup", "--not-referenced", "--output", filepath.Join(dir, "x"))
	require.Contains(t, err.Error(), "requires --all")

	// default is the current operator only
	nscRun(t, "backup", "--output", filepath.Join(dir, "cur"))
	cur := readWorld(t, filepath.Join(dir, "cur.json"))
	require.Len(t, cur.Store.Operators, 1)
	require.Equal(t, "P", cur.Store.Operators[0].Name)
	require.Empty(t, cur.Keys.NotReferenced)
	require.Empty(t, cur.Keys.NotReferencedScope)

	all := filepath.Join(dir, "all.json")
	o := nscRun(t, "backup", "--all", "--not-referenced", "--output", all)
	require.Contains(t, o.Out+o.Err, "may be used by other stores sharing the keystore")
	f := readWorld(t, all)
	require.Len(t, f.Store.Operators, 2)
	require.Len(t, f.Keys.NotReferenced, 1)
	require.Equal(t, AbbrevHomePaths(GetConfig().StoreRoot), f.Keys.NotReferencedScope)
	require.Len(t, f.Keys.Keys, 4)

	// restore a single operator: only its keys come back
	dst := NewEmptyStore(t)
	defer dst.Done(t)
	nscRun(t, "restore", "--operator", "O", all)
	require.Equal(t, []string{"O"}, GetConfig().ListOperators())
	require.Len(t, keyFiles(t, dst.KeysDir), 2)
}

func Test_RestoreModes(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "operator", "--name", "P")
	nscRun(t, "add", "account", "--name", "PA")
	all := filepath.Join(t.TempDir(), "all.json")
	nscRun(t, "backup", "--all", "--output", all)

	dst := NewEmptyStore(t)
	defer dst.Done(t)
	err := nscRunErr(t, "restore", "--no-keys", "--keys-only", all)
	require.Contains(t, err.Error(), "mutually exclusive")

	// keys only: the operators don't have to exist, so keystores can be merged first
	o := nscRun(t, "restore", "--keys-only", "--operator", "P", all)
	require.Contains(t, o.Out+o.Err, "the keys belong to operator(s) P")
	require.Empty(t, GetConfig().ListOperators())
	require.Len(t, keyFiles(t, dst.KeysDir), 2)
	o = nscRun(t, "restore", "--keys-only", all)
	require.Contains(t, o.Out+o.Err, "restored 2 key(s), 2 already in the keystore")
	require.Contains(t, o.Out+o.Err, "the keys belong to operator(s) O, P")
	require.Equal(t, keyFiles(t, src.KeysDir), keyFiles(t, dst.KeysDir))

	// then the store on its own
	o = nscRun(t, "restore", "--no-keys", all)
	require.Contains(t, o.Out+o.Err, "keys not restored (--no-keys)")
	requireSameStore(t, src, dst)
}

func Test_RestoreChecksWholeBackup(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "operator", "--name", "P")
	nscRun(t, "add", "account", "--name", "PA")
	dir := t.TempDir()
	all := filepath.Join(dir, "all.json")
	nscRun(t, "backup", "--all", "--output", all)

	// a problem in P can't be hidden by restoring only O
	f := readWorld(t, all)
	for i := range f.Store.Operators {
		if f.Store.Operators[i].Name == "P" {
			acct := &f.Store.Operators[i].Accounts[0]
			acct.JWT = breakSignature(acct.JWT)
		}
	}
	bad := writeWorld(t, filepath.Join(dir, "bad.json"), f)
	dst := NewEmptyStore(t)
	defer dst.Done(t)
	err := nscRunErr(t, "restore", "--operator", "O", bad)
	require.Contains(t, err.Error(), "account P/PA signature")
	require.Contains(t, err.Error(), "--allow-inconsistent")
	require.Empty(t, GetConfig().ListOperators())
}

func Test_BackupRefusesSymlink(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	dir := t.TempDir()
	target := filepath.Join(dir, "elsewhere")
	require.NoError(t, os.WriteFile(target, nil, 0644))
	require.NoError(t, os.Symlink(target, filepath.Join(dir, "bk.json")))
	err := nscRunErr(t, "backup", "--output", filepath.Join(dir, "bk"), "--force")
	require.Contains(t, err.Error(), "symlink")
	d, err := os.ReadFile(target)
	require.NoError(t, err)
	require.Empty(t, d)
}

// accountKeyID is the id of the key identifying account name in operator O
func accountKeyID(t *testing.T, name string) string {
	t.Helper()
	s, err := GetConfig().LoadStore("O")
	require.NoError(t, err)
	ac, err := s.ReadAccountClaim(name)
	require.NoError(t, err)
	return store.CanonicalKeyID(identityKey(ac.Subject, ac.PublicKey))
}

// runMoves runs the commands a bad key file refusal prints
func runMoves(t *testing.T, msg string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("moves are posix shell commands")
	}
	_, cmds, ok := strings.Cut(msg, "then run again:\n")
	require.True(t, ok, msg)
	out, err := exec.Command("/bin/sh", "-ec", cmds).CombinedOutput()
	require.NoError(t, err, string(out))
}

func Test_BackupBadKeyFiles(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "account", "--name", "B")
	// A's file holds another valid key, B's can't be read
	a, b := accountKeyID(t, "A"), accountKeyID(t, "B")
	_, _, other := CreateAccountKey(t)
	require.NoError(t, os.WriteFile(store.GetKeyPath(a), []byte(mustSeed(t, other)), 0600))
	require.NoError(t, os.WriteFile(store.GetKeyPath(b), []byte("not a seed"), 0600))

	// both are listed in one refusal, even with --allow-inconsistent
	out := filepath.Join(t.TempDir(), "bk")
	err := nscRunErr(t, "backup", "--output", out, "--allow-inconsistent")
	require.Contains(t, err.Error(), "2 bad key file(s)")
	require.Contains(t, err.Error(), "does not hold the key")
	_, err2 := os.Lstat(out + ".json")
	require.True(t, os.IsNotExist(err2))

	// once they are moved aside the keys are just offline
	runMoves(t, err.Error())
	_, err2 = os.Stat(store.GetKeyPath(a))
	require.True(t, os.IsNotExist(err2))
	o := nscRun(t, "backup", "--output", out)
	require.Contains(t, o.Out+o.Err, a)
	require.Contains(t, o.Out+o.Err, b)
	require.Contains(t, o.Out+o.Err, "offline")
}

func breakSignature(token string) string {
	parts := strings.Split(strings.TrimSpace(token), ".")
	sig := []byte(parts[2])
	if sig[5] == 'A' {
		sig[5] = 'B'
	} else {
		sig[5] = 'A'
	}
	parts[2] = string(sig)
	return strings.Join(parts, ".")
}

func Test_BackupInconsistentStore(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	s, err := GetConfig().LoadStore("O")
	require.NoError(t, err)
	d, err := s.ReadRawAccountClaim("A")
	require.NoError(t, err)
	require.NoError(t, s.Write([]byte(breakSignature(string(d))), store.Accounts, "A", store.JwtName("A")))

	out := filepath.Join(t.TempDir(), "bk.json")
	err = nscRunErr(t, "backup", "--output", out)
	require.Contains(t, err.Error(), "found 1 inconsistenc")
	require.Contains(t, err.Error(), "account O/A signature")
	_, err = os.Lstat(out)
	require.True(t, os.IsNotExist(err))

	// allowed: written, with the problem recorded
	o := nscRun(t, "backup", "--output", out, "--allow-inconsistent")
	require.Contains(t, o.Out+o.Err, "inconsistent: account O/A signature")
	f := readWorld(t, out)
	require.Len(t, f.Inconsistencies, 1)
	require.Equal(t, issueSignature, f.Inconsistencies[0].Kind)
	require.Equal(t, "account O/A", f.Inconsistencies[0].Entity)

	// restore checks again: the record isn't trusted, and doesn't excuse it
	dst := NewEmptyStore(t)
	defer dst.Done(t)
	err = nscRunErr(t, "restore", out)
	require.Contains(t, err.Error(), "account O/A signature")
	f.Inconsistencies = nil
	writeWorld(t, out, f)
	err = nscRunErr(t, "restore", out)
	require.Contains(t, err.Error(), "account O/A signature")
	nscRun(t, "restore", "--allow-inconsistent", out)
	requireSameStore(t, src, dst)
}

func Test_BackupForeignIssuerIsInconsistent(t *testing.T) {
	// a post-quantum account can't be verified without its issuer key, an
	// ed25519 one verifies on its own: both are inconsistent alike
	for name, alg := range map[string]nkeys.Alg{"mldsa44": nkeys.AlgMLDSA44, "ed25519": nkeys.AlgEd25519} {
		t.Run(name, func(t *testing.T) {
			ts := NewEmptyStore(t)
			defer ts.Done(t)
			nscRun(t, "add", "operator", "--name", "O", "--alg", name)
			nscRun(t, "add", "account", "--name", "A")
			// A re-signed by a key that isn't the operator's
			s, err := GetConfig().LoadStore("O")
			require.NoError(t, err)
			ac, err := s.ReadAccountClaim("A")
			require.NoError(t, err)
			foreign, err := nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
			require.NoError(t, err)
			token, err := ac.Encode(foreign)
			require.NoError(t, err)
			require.NoError(t, s.Write([]byte(token), store.Accounts, "A", store.JwtName("A")))

			out := filepath.Join(t.TempDir(), "bk.json")
			err = nscRunErr(t, "backup", "--output", out)
			require.ErrorContains(t, err, "account O/A")
			require.NoFileExists(t, out)

			nscRun(t, "backup", "--allow-inconsistent", "--output", out)
			require.Len(t, readWorld(t, out).Inconsistencies, 1)
		})
	}
}

func Test_BackupStrictUserSignedByIdentity(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "edit", "operator", "--sk", "generate", "--require-signing-keys")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "edit", "account", "--name", "A", "--sk", "generate")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	// re-sign U with A's identity key, which a strict operator doesn't allow
	s, err := GetConfig().LoadStore("O")
	require.NoError(t, err)
	uc, err := s.ReadUserClaim("A", "U")
	require.NoError(t, err)
	ks := store.NewKeyStore("O")
	akp, err := ks.GetKeyPair(accountKeyID(t, "A"))
	require.NoError(t, err)
	uc.IssuerAccount = ""
	token, err := uc.Encode(akp)
	require.NoError(t, err)
	require.NoError(t, s.Write([]byte(token), store.Accounts, "A", store.Users, store.JwtName("U")))

	// the same rule nsc validate applies
	err = nscRunErr(t, "backup", "--output", filepath.Join(t.TempDir(), "bk"))
	require.Contains(t, err.Error(), "user O/A/U issuer: not signed by a key of account A")
}

func Test_RestoreBadKeyFileWritesNothing(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	bk := filepath.Join(t.TempDir(), "bk.json")
	nscRun(t, "backup", "--output", bk)
	f := readWorld(t, bk)

	dst := NewEmptyStore(t)
	defer dst.Done(t)
	fp := store.GetKeyPath(f.Keys.Keys[0].ID)
	require.NoError(t, os.MkdirAll(filepath.Dir(fp), 0700))
	require.NoError(t, os.WriteFile(fp, []byte("not a seed"), 0600))

	err := nscRunErr(t, "restore", "--allow-inconsistent", bk)
	require.Contains(t, err.Error(), "1 bad key file(s)")
	require.Contains(t, err.Error(), "can't be used")
	require.Empty(t, GetConfig().ListOperators())

	// once the file is moved aside, the retry isn't blocked by a half-written store
	runMoves(t, err.Error())
	nscRun(t, "restore", bk)
	requireSameStore(t, src, dst)
}

func Test_RestoreSkipsBadSeeds(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	dir := t.TempDir()
	bk := filepath.Join(dir, "bk.json")
	nscRun(t, "backup", "--output", bk)
	f := readWorld(t, bk)
	bad := f.Keys.Keys[0].ID
	f.Keys.Keys[0].Seed, f.Keys.Keys[1].Seed = f.Keys.Keys[1].Seed, f.Keys.Keys[0].Seed
	swapped := writeWorld(t, filepath.Join(dir, "s.json"), f)

	dst := NewEmptyStore(t)
	defer dst.Done(t)
	err := nscRunErr(t, "restore", swapped)
	require.Contains(t, err.Error(), "found 2 inconsistenc")
	require.Contains(t, err.Error(), "doesn't match its id")

	o := nscRun(t, "restore", "--allow-inconsistent", swapped)
	require.Contains(t, o.Out+o.Err, "key "+bad+" has a bad seed and was not restored - it is offline")
	require.Contains(t, o.Out+o.Err, "restored 0 key(s)")
	require.Empty(t, keyFiles(t, dst.KeysDir))
	require.Equal(t, storeFiles(t, src.StoreDir), storeFiles(t, dst.StoreDir))
}

func Test_RestoreRefusals(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	dir := t.TempDir()
	bk := filepath.Join(dir, "bk.json")
	nscRun(t, "backup", "--output", bk)

	// output exists
	err := nscRunErr(t, "backup", "--output", bk)
	require.Contains(t, err.Error(), "--force")
	nscRun(t, "backup", "--output", bk, "--force")

	// the operator already exists - restore doesn't merge, even when allowed
	err = nscRunErr(t, "restore", "--allow-inconsistent", bk)
	require.Contains(t, err.Error(), "already exists")

	dst := NewEmptyStore(t)
	defer dst.Done(t)

	refuse := func(contains string, args ...string) {
		t.Helper()
		err := nscRunErr(t, append([]string{"restore"}, args...)...)
		require.Contains(t, err.Error(), contains)
	}
	// fatal: refused even with --allow-inconsistent
	fatal := func(contains string, fp string) {
		t.Helper()
		refuse(contains, "--allow-inconsistent", fp)
	}
	// inconsistent: refused, then restored when allowed (and rolled back)
	inconsistent := func(contains string, fp string) {
		t.Helper()
		refuse(contains, fp)
		refuse("--allow-inconsistent", fp)
		nscRun(t, "restore", "--allow-inconsistent", "--dry-run", fp)
	}
	refuse("not in the backup", "--operator", "X", bk)

	// header checks
	f := readWorld(t, bk)
	f.Type = "io.nats.nsc.v2"
	fatal("unsupported type", writeWorld(t, filepath.Join(dir, "v.json"), f))
	f.Type = "nsc-world"
	fatal("is not an nsc backup", writeWorld(t, filepath.Join(dir, "t.json"), f))
	f = readWorld(t, bk)
	f.Contains = append(f.Contains, "activations")
	fatal(`contains "activations"`, writeWorld(t, filepath.Join(dir, "c.json"), f))
	f = readWorld(t, bk)
	f.Contains, f.Store = []string{sectionKeys}, nil
	fatal("doesn't contain the store", writeWorld(t, filepath.Join(dir, "ko.json"), f))
	f = readWorld(t, bk)
	f.Keys.Encryption = "age"
	fatal(`encryption "age"`, writeWorld(t, filepath.Join(dir, "e.json"), f))
	f = readWorld(t, bk)
	f.Contains = []string{sectionStore}
	fatal("has keys but doesn't say it contains them", writeWorld(t, filepath.Join(dir, "undeclared.json"), f))

	// duplicates
	f = readWorld(t, bk)
	f.Keys.Keys = append(f.Keys.Keys, f.Keys.Keys[0])
	fatal("duplicate key", writeWorld(t, filepath.Join(dir, "d.json"), f))
	f = readWorld(t, bk)
	a := f.Store.Operators[0].Accounts
	f.Store.Operators[0].Accounts = append(a, a[0])
	fatal("duplicate account", writeWorld(t, filepath.Join(dir, "d2.json"), f))

	// a directory name that escapes the store root
	f = readWorld(t, bk)
	f.Store.Operators[0].Nsc.Dir = "../evil"
	fatal("invalid directory name", writeWorld(t, filepath.Join(dir, "evil.json"), f))
	// the name and the meta name build paths too: the creds directory and
	// the operator jwt
	for i, n := range []string{"../../../tmp/evil", `..\evil`, `a\b`} {
		f = readWorld(t, bk)
		f.Store.Operators[0].Name = n
		fatal("invalid operator name", writeWorld(t, filepath.Join(dir, fmt.Sprintf("name%d.json", i)), f))
	}
	f = readWorld(t, bk)
	var meta map[string]any
	require.NoError(t, json.Unmarshal(f.Store.Operators[0].Nsc.Meta, &meta))
	meta["name"] = "../../../tmp/evil"
	f.Store.Operators[0].Nsc.Meta, err = json.Marshal(meta)
	require.NoError(t, err)
	fatal("nsc meta names operator", writeWorld(t, filepath.Join(dir, "meta.json"), f))
	// two operators in one directory, one of them without nsc metadata
	f = readWorld(t, bk)
	p := f.Store.Operators[0]
	f.Store.Operators[0].Nsc = nil
	p.Name, p.ID = "P", "P"+p.ID[1:]
	f.Store.Operators = append(f.Store.Operators, p)
	fatal("duplicate operator dir", writeWorld(t, filepath.Join(dir, "dirs.json"), f))

	// key sets both ways
	f = readWorld(t, bk)
	f.Keys.Keys = f.Keys.Keys[1:]
	inconsistent("has no seed in the backup", writeWorld(t, filepath.Join(dir, "k1.json"), f))
	f = readWorld(t, bk)
	_, _, extra := CreateAccountKey(t)
	k, err := newWorldKey(mustID(t, extra), extra)
	require.NoError(t, err)
	f.Keys.Keys = append(f.Keys.Keys, *k)
	inconsistent("isn't referenced by the store", writeWorld(t, filepath.Join(dir, "k2.json"), f))

	// which operators a key belongs to comes from the store; a key that
	// says otherwise is inconsistent
	f = readWorld(t, bk)
	f.Keys.Keys[0].Operators = []string{"OTHER"}
	inconsistent("lists operators [OTHER]", writeWorld(t, filepath.Join(dir, "owners.json"), f))

	// a refusal lists every problem: a fatal one and an inconsistency
	f = readWorld(t, bk)
	a2 := f.Store.Operators[0].Accounts
	f.Store.Operators[0].Accounts = append(a2, a2[0])
	f.Keys.Keys = f.Keys.Keys[1:]
	err = nscRunErr(t, "restore", "--allow-inconsistent", writeWorld(t, filepath.Join(dir, "both.json"), f))
	require.Contains(t, err.Error(), "duplicate account")
	require.Contains(t, err.Error(), "has no seed in the backup")
	require.NotContains(t, err.Error(), "use --allow-inconsistent")

	// refs must match the jwt
	f = readWorld(t, bk)
	f.Store.Operators[0].Accounts[0].Keys[0].Role = roleSigning
	inconsistent("key references don't match its jwt", writeWorld(t, filepath.Join(dir, "r.json"), f))

	// a jwt with a broken signature
	f = readWorld(t, bk)
	acct := &f.Store.Operators[0].Accounts[0]
	acct.JWT = breakSignature(acct.JWT)
	inconsistent("account O/A signature", writeWorld(t, filepath.Join(dir, "j.json"), f))

	// nothing was written by any of the refusals or dry runs
	require.Empty(t, GetConfig().ListOperators())
	require.Empty(t, keyFiles(t, dst.KeysDir))

	// dry run checks but writes nothing
	o := nscRun(t, "restore", "--dry-run", bk)
	require.Contains(t, o.Out+o.Err, "would restore operator")
	require.Empty(t, GetConfig().ListOperators())
	require.Empty(t, keyFiles(t, dst.KeysDir))

	// keys restored twice: the second time they are already present
	nscRun(t, "restore", "--keys-only", bk)
	o = nscRun(t, "restore", "--keys-only", bk)
	require.Contains(t, o.Out+o.Err, "restored 0 key(s), 3 already in the keystore")
	nscRun(t, "restore", "--no-keys", bk)
	requireSameStore(t, src, dst)
}

// useDirs points nsc at the given config, store and keystore directories, as
// the -H, --config-dir, --data-dir and --keystore-dir flags do
func useDirs(t *testing.T, cfg, data, keys string) {
	t.Helper()
	_, err := LoadOrInit(cfg, data, keys)
	require.NoError(t, err)
}

func Test_RestoreIntoAllDirs(t *testing.T) {
	src := buildFullStore(t, "mldsa44")
	defer src.Done(t)
	bk := filepath.Join(t.TempDir(), "bk.json")
	nscRun(t, "backup", "--output", bk)

	// restore into a fresh -H directory, e.g. to check a backup before switching to it
	h := filepath.Join(t.TempDir(), "h")
	cfg, data, keys, err := allDirs(h)
	require.NoError(t, err)
	useDirs(t, cfg, data, keys)
	nscRun(t, "restore", bk)

	require.FileExists(t, filepath.Join(h, "stores", "O", "O.jwt"))
	require.Equal(t, storeFiles(t, src.StoreDir), storeFiles(t, data))
	require.Equal(t, keyFiles(t, src.KeysDir), keyFiles(t, keys))
	nscRun(t, "env", "--operator", "O")
	nscRun(t, "validate", "--all-accounts")
}

func Test_RestoreIntoSeparateDirs(t *testing.T) {
	src := buildFullStore(t, "ed25519")
	defer src.Done(t)
	bk := filepath.Join(t.TempDir(), "bk.json")
	nscRun(t, "backup", "--output", bk)

	// the store and the keystore in unrelated places, e.g. keys on a mounted volume
	dir := t.TempDir()
	data, vault := filepath.Join(dir, "data"), filepath.Join(dir, "vault")
	useDirs(t, filepath.Join(dir, "config"), data, vault)
	nscRun(t, "restore", bk)

	require.Equal(t, storeFiles(t, src.StoreDir), storeFiles(t, data))
	require.Equal(t, keyFiles(t, src.KeysDir), keyFiles(t, vault))
	nscRun(t, "env", "--operator", "O")
	nscRun(t, "validate", "--all-accounts")
}

func Test_RestoreMergesKeystores(t *testing.T) {
	dir := t.TempDir()
	backup := func(name string) (map[string]string, string) {
		ts := NewEmptyStore(t)
		defer ts.Done(t)
		nscRun(t, "add", "operator", "--name", name)
		nscRun(t, "add", "account", "--name", name+"A")
		bk := filepath.Join(dir, name+".json")
		nscRun(t, "backup", "--output", bk)
		return keyFiles(t, ts.KeysDir), bk
	}
	oKeys, oBk := backup("O")
	pKeys, pBk := backup("P")

	// both keystores into one --keystore-dir, before any store exists
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	vault := filepath.Join(dir, "vault")
	useDirs(t, ts.ConfigDir, ts.StoreDir, vault)
	o := nscRun(t, "restore", "--keys-only", oBk)
	require.Contains(t, o.Out+o.Err, "the keys belong to operator(s) O")
	o = nscRun(t, "restore", "--keys-only", pBk)
	require.Contains(t, o.Out+o.Err, "the keys belong to operator(s) P")

	want := map[string]string{}
	for k, v := range oKeys {
		want[k] = v
	}
	for k, v := range pKeys {
		want[k] = v
	}
	require.Equal(t, want, keyFiles(t, vault))
	require.Empty(t, GetConfig().ListOperators())

	// the stores follow
	nscRun(t, "restore", "--no-keys", oBk)
	nscRun(t, "restore", "--no-keys", pBk)
	require.Equal(t, []string{"O", "P"}, GetConfig().ListOperators())
	nscRun(t, "env", "--operator", "P")
	nscRun(t, "validate", "--all-accounts")
}

func mustID(t *testing.T, kp nkeys.KeyPair) string {
	id, err := kp.ID()
	require.NoError(t, err)
	return id
}

func mustSeed(t *testing.T, kp nkeys.KeyPair) string {
	s, err := kp.Seed()
	require.NoError(t, err)
	return string(s)
}

func Test_BackupRestoreCreds(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	for _, u := range []string{"keyless", "lost", "stale", "plain"} {
		nscRun(t, "add", "user", "--account", "A", "--name", u)
	}
	s, err := GetConfig().LoadStore("O")
	require.NoError(t, err)
	userID := func(name string) string {
		uc, err := s.ReadUserClaim("A", name)
		require.NoError(t, err)
		return store.CanonicalKeyID(uc.Subject)
	}
	ks := store.NewKeyStore("O")
	credsPath := func(name string) string { return ks.CalcUserCredsPath("A", name) }

	// keyless: the key file is gone, its creds file still holds the seed
	keyless := userID("keyless")
	require.NoError(t, os.Remove(store.GetKeyPath(keyless)))
	// lost: the store lost the user, its creds file remains
	lost := userID("lost")
	require.NoError(t, os.Remove(filepath.Join(src.StoreDir, "O", "accounts", "A", "users", "lost.jwt")))
	// stale: the creds file holds an older jwt than the store
	old, err := os.ReadFile(credsPath("stale"))
	require.NoError(t, err)
	nscRun(t, "edit", "user", "--account", "A", "--name", "stale", "--tag", "x")
	require.NoError(t, os.WriteFile(credsPath("stale"), old, 0o600))
	// creds for an account the store doesn't have
	require.NoError(t, os.MkdirAll(ks.CalcAccountCredsDir("GONE"), 0o700))
	require.NoError(t, os.WriteFile(ks.CalcUserCredsPath("GONE", "x"), old, 0o600))

	// by default creds are only checked and reported, nothing is recovered
	plain := filepath.Join(t.TempDir(), "plain.json")
	o := nscRun(t, "backup", "--output", plain)
	out := o.Out + o.Err
	require.Contains(t, out, "user O/A/lost isn't in the store, only in its creds file - use --recover-from-creds")
	require.Contains(t, out, "the seed for user O/A/keyless is only in its creds file - use --recover-from-creds")
	require.Contains(t, out, "creds file for user O/A/stale is stale")
	pf := readWorld(t, plain)
	for _, u := range pf.Store.Operators[0].Accounts[0].Users {
		require.NotEqual(t, "lost", u.Name)
	}
	for _, k := range pf.Keys.Keys {
		require.NotEqual(t, keyless, k.ID)
	}

	bk := filepath.Join(t.TempDir(), "bk.json")
	o = nscRun(t, "backup", "--recover-from-creds", "--output", bk)
	out = o.Out + o.Err
	require.Contains(t, out, "user O/A/lost isn't in the store - recovered from its creds file")
	require.Contains(t, out, "creds file for user O/A/stale is stale")
	require.Contains(t, out, `is for account "GONE", which isn't in the store`)
	require.NotContains(t, out, keyless+"  user", "the keyless user's seed came from its creds")

	f := readWorld(t, bk)
	users := map[string]worldUser{}
	for _, u := range f.Store.Operators[0].Accounts[0].Users {
		users[u.Name] = u
	}
	require.True(t, users["lost"].FromCreds)
	require.False(t, users["plain"].FromCreds)
	ids := map[string]bool{}
	for _, k := range f.Keys.Keys {
		ids[k.ID] = true
	}
	require.True(t, ids[keyless])
	require.True(t, ids[lost])

	// restore brings back every user, and a creds file for each
	dst := NewEmptyStore(t)
	defer dst.Done(t)
	o = nscRun(t, "restore", bk)
	require.Contains(t, o.Out+o.Err, "restored 4 creds file(s), 0 already in the keystore")
	for _, u := range []string{"keyless", "lost", "stale", "plain"} {
		require.FileExists(t, filepath.Join(dst.StoreDir, "O", "accounts", "A", "users", u+".jwt"))
		require.FileExists(t, credsPath(u))
	}
	// the stale creds were regenerated from the store's jwt
	d, err := os.ReadFile(credsPath("stale"))
	require.NoError(t, err)
	require.False(t, bytes.Equal(old, d), "stale creds file was regenerated")

	// an existing creds file that differs is never replaced
	require.NoError(t, os.WriteFile(credsPath("plain"), old, 0o600))
	err = nscRunErr(t, "restore", "--keys-only", bk)
	require.Contains(t, err.Error(), "already has a different creds file for O/A/plain")
}

func Test_BackupUnreadableCredsDir(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test can't read")
	}
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	ks := store.NewKeyStore("O")
	dir := ks.CalcAccountCredsDir("A")
	require.NoError(t, os.Chmod(dir, 0o000))
	defer os.Chmod(dir, 0o700)

	bk := filepath.Join(t.TempDir(), "bk.json")
	err := nscRunErr(t, "backup", "--output", bk)
	require.Contains(t, err.Error(), "can't read the creds directory")
	require.NoFileExists(t, bk)

	// no creds directory at all is fine
	require.NoError(t, os.Chmod(dir, 0o700))
	require.NoError(t, os.RemoveAll(filepath.Join(store.GetKeysDir(), store.CredsDir)))
	nscRun(t, "backup", "--output", bk)
}

func Test_RestoreRefusesSymlinkedCreds(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	bk := filepath.Join(t.TempDir(), "bk.json")
	nscRun(t, "backup", "--output", bk)

	dst := NewEmptyStore(t)
	defer dst.Done(t)
	ks := store.NewKeyStore("O")
	fp := ks.CalcUserCredsPath("A", "U")
	require.NoError(t, os.MkdirAll(filepath.Dir(fp), 0o700))
	// a dangling link: reading it says "not found", writing would follow it
	target := filepath.Join(t.TempDir(), "elsewhere.creds")
	require.NoError(t, os.Symlink(target, fp))

	err := nscRunErr(t, "restore", bk)
	require.Contains(t, err.Error(), "is a symlink")
	require.NoFileExists(t, target)
	require.Empty(t, GetConfig().ListOperators(), "nothing restored")

	// a linked creds directory is fine
	require.NoError(t, os.Remove(fp))
	real := filepath.Join(t.TempDir(), "creds-volume")
	require.NoError(t, os.MkdirAll(real, 0o700))
	require.NoError(t, os.RemoveAll(filepath.Dir(fp)))
	require.NoError(t, os.Symlink(real, filepath.Dir(fp)))
	nscRun(t, "restore", bk)
	require.FileExists(t, filepath.Join(real, "U.creds"))

}

func Test_BackupFollowsLinkedCredsDirs(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks")
	}
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	ks := store.NewKeyStore("O")
	acctDir := ks.CalcAccountCredsDir("A")
	opDir := filepath.Dir(acctDir)
	// the account's creds live on another volume, reached through a link,
	// and the store lost the user: only the linked creds file has it
	vol := filepath.Join(t.TempDir(), "volume")
	require.NoError(t, os.Rename(acctDir, vol))
	require.NoError(t, os.Symlink(vol, acctDir))
	require.NoError(t, os.Remove(filepath.Join(ts.StoreDir, "O", "accounts", "A", "users", "U.jwt")))
	o := nscRun(t, "backup", "--recover-from-creds", "--output", filepath.Join(t.TempDir(), "bk.json"))
	require.Contains(t, o.Out+o.Err, "user O/A/U isn't in the store - recovered from its creds file")

	// dangling links refuse rather than look like no creds, at either level
	require.NoError(t, os.Remove(acctDir))
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "gone"), acctDir))
	err := nscRunErr(t, "backup", "--output", filepath.Join(t.TempDir(), "a.json"))
	require.Contains(t, err.Error(), "can't read the creds directory")
	require.NoError(t, os.RemoveAll(opDir))
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "gone"), opDir))
	err = nscRunErr(t, "backup", "--output", filepath.Join(t.TempDir(), "o.json"))
	require.Contains(t, err.Error(), "doesn't exist")

	// or above them: creds/ itself is a dangling link
	require.NoError(t, os.Remove(opDir))
	credsDir := filepath.Dir(opDir)
	require.NoError(t, os.RemoveAll(credsDir))
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "gone"), credsDir))
	err = nscRunErr(t, "backup", "--output", filepath.Join(t.TempDir(), "c.json"))
	require.Contains(t, err.Error(), "doesn't exist")

	// a creds directory that isn't there at all is fine
	require.NoError(t, os.Remove(credsDir))
	nscRun(t, "backup", "--output", filepath.Join(t.TempDir(), "none.json"))
}

// requireOwnerOnly checks a file is mode 0600; windows has no unix modes
func requireOwnerOnly(t *testing.T, info os.FileInfo) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func Test_RestoreUserIssuedForAnotherAccount(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "account", "--name", "B")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	bk := filepath.Join(t.TempDir(), "bk.json")
	nscRun(t, "backup", "--output", bk)

	// U, signed by A, says it was issued for B
	f := readWorld(t, bk)
	o := &f.Store.Operators[0]
	ai := slices.IndexFunc(o.Accounts, func(a worldAccount) bool { return a.Name == "A" })
	bi := slices.IndexFunc(o.Accounts, func(a worldAccount) bool { return a.Name == "B" })
	u := &o.Accounts[ai].Users[0]
	uc, ok := store.UnverifiedClaims[*jwt.UserClaims](u.JWT)
	require.True(t, ok)
	uc.IssuerAccount = o.Accounts[bi].ID
	ks := store.NewKeyStore("O")
	akp, err := ks.GetKeyPair(o.Accounts[ai].ID)
	require.NoError(t, err)
	tok, err := uc.Encode(akp)
	require.NoError(t, err)
	u.JWT = tok
	fp := writeWorld(t, filepath.Join(t.TempDir(), "u.json"), f)

	dst := NewEmptyStore(t)
	defer dst.Done(t)
	err = nscRunErr(t, "restore", fp)
	require.ErrorContains(t, err, "issued for account")
}

func Test_BackupTrimsStoreJWTs(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "U")
	// a trailing newline, as an editor leaves, isn't a different jwt
	fp := filepath.Join(ts.StoreDir, "O", store.Accounts, "A", store.Users, store.JwtName("U"))
	d, err := os.ReadFile(fp)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(fp, append(d, '\n'), 0o600))
	o := nscRun(t, "backup", "--output", filepath.Join(t.TempDir(), "bk.json"))
	require.NotContains(t, o.Out+o.Err, "is stale")
}

func Test_BackupNoKeysSkipsRecoverHint(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	o := nscRun(t, "add", "user", "--account", "A", "--name", "U")
	_ = o
	// the user's seed is only in its creds file
	uc, err := GetConfig().LoadStore("O")
	require.NoError(t, err)
	claim, err := uc.ReadUserClaim("A", "U")
	require.NoError(t, err)
	ks := store.NewKeyStore("O")
	require.NoError(t, ks.Remove(claim.Subject))

	out := nscRun(t, "backup", "--output", filepath.Join(t.TempDir(), "bk.json"))
	require.Contains(t, out.Out+out.Err, "use --recover-from-creds")
	out = nscRun(t, "backup", "--no-keys", "--output", filepath.Join(t.TempDir(), "nk.json"))
	require.NotContains(t, out.Out+out.Err, "use --recover-from-creds")
}

func Test_BadFileMovesKeepPaths(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	ks := store.NewKeyStore("O")
	a := ks.CalcUserCredsPath("A", "admin")
	b := ks.CalcUserCredsPath("B", "admin")
	c := &worldChecks{badFiles: []badKeyFile{{a, "bad"}, {b, "bad"}}}
	msg := c.err(false).Error()
	var targets []string
	for _, l := range strings.Split(msg, "\n") {
		if f := strings.Fields(l); len(f) == 3 && f[0] == "mv" {
			targets = append(targets, f[2])
		}
	}
	require.Len(t, targets, 2)
	require.NotEqual(t, targets[0], targets[1], "same-named files don't overwrite each other")
	require.Contains(t, targets[0], filepath.Join(store.CredsDir, "O", "A", "admin.creds"))
}

// resignUser replaces the jwt of a user in a backup with one named n, signed
// by its account
func resignUser(t *testing.T, f *worldFile, acct string, i int, n string) {
	t.Helper()
	o := &f.Store.Operators[0]
	ai := slices.IndexFunc(o.Accounts, func(a worldAccount) bool { return a.Name == acct })
	u := &o.Accounts[ai].Users[i]
	uc, ok := store.UnverifiedClaims[*jwt.UserClaims](u.JWT)
	require.True(t, ok)
	uc.Name = n
	ks := store.NewKeyStore("O")
	akp, err := ks.GetKeyPair(o.Accounts[ai].ID)
	require.NoError(t, err)
	tok, err := uc.Encode(akp)
	require.NoError(t, err)
	u.JWT = tok
}

func Test_RestoreUsesJWTNames(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "alice")
	nscRun(t, "add", "user", "--account", "A", "--name", "carol")
	dir := t.TempDir()
	bk := filepath.Join(dir, "bk.json")
	nscRun(t, "backup", "--output", bk)

	// a backup whose names say something else than the jwts: the jwt names
	// are what is written
	f := readWorld(t, bk)
	f.Store.Operators[0].Accounts[0].Users[0].Name = "bob"
	renamed := writeWorld(t, filepath.Join(dir, "renamed.json"), f)

	// jwt names that aren't one path element, or that two users share
	f = readWorld(t, bk)
	resignUser(t, f, "A", 0, "../../../tmp/evil")
	evil := writeWorld(t, filepath.Join(dir, "evil.json"), f)
	f = readWorld(t, bk)
	resignUser(t, f, "A", 1, "ALICE")
	twins := writeWorld(t, filepath.Join(dir, "twins.json"), f)
	f = readWorld(t, bk)
	resignUser(t, f, "A", 0, "al\x00ice")
	nul := writeWorld(t, filepath.Join(dir, "nul.json"), f)

	dst := NewEmptyStore(t)
	defer dst.Done(t)
	err := nscRunErr(t, "restore", "--allow-inconsistent", evil)
	require.ErrorContains(t, err, "can't be used")
	err = nscRunErr(t, "restore", "--allow-inconsistent", nul)
	require.ErrorContains(t, err, "control characters")
	err = nscRunErr(t, "restore", "--allow-inconsistent", twins)
	require.ErrorContains(t, err, `another entity is named "ALICE"`)
	require.Empty(t, GetConfig().ListOperators())

	o := nscRun(t, "restore", renamed)
	require.Contains(t, o.Out+o.Err, `user O/A/bob is written as "alice", the name in its jwt`)
	requireSameStore(t, src, dst)
}

func Test_BackupRefusesFilesOffTheLayout(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	nscRun(t, "add", "operator", "--name", "O")
	nscRun(t, "add", "account", "--name", "A")
	nscRun(t, "add", "user", "--account", "A", "--name", "alice")
	od := filepath.Join(ts.StoreDir, "O")
	users := filepath.Join(od, store.Accounts, "A", store.Users)
	bk := filepath.Join(t.TempDir(), "bk.json")

	// a user file renamed by hand
	require.NoError(t, os.Rename(filepath.Join(users, "alice.jwt"), filepath.Join(users, "bob.jwt")))
	err := nscRunErr(t, "backup", "--output", bk)
	require.ErrorContains(t, err, `bob.jwt  holds user "alice" - the file name must match the name in its jwt`)
	require.ErrorContains(t, err, "nsc describe jwt -f")
	require.NoFileExists(t, bk)
	require.NoError(t, os.Rename(filepath.Join(users, "bob.jwt"), filepath.Join(users, "alice.jwt")))

	// a jwt outside the layout, as an old nsc wrote for a name with a path
	stray := filepath.Join(od, "one", "one", "two.jwt")
	require.NoError(t, os.MkdirAll(filepath.Dir(stray), 0o700))
	d, err := os.ReadFile(filepath.Join(od, store.Accounts, "A", "A.jwt"))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(stray, d, 0o600))
	err = nscRunErr(t, "backup", "--output", bk)
	require.ErrorContains(t, err, "two.jwt  isn't where nsc keeps jwts")
	require.NoFileExists(t, bk)

	require.NoError(t, os.RemoveAll(filepath.Join(od, "one")))
	nscRun(t, "backup", "--output", bk)
}
