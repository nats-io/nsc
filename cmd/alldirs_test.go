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
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/home"
	"github.com/stretchr/testify/require"
)

func TestAllDirsLayout(t *testing.T) {
	d := MakeTempDir(t)
	cfg, data, keys, err := allDirs(d)
	require.NoError(t, err)
	require.Equal(t, d, cfg)
	require.Equal(t, filepath.Join(d, "stores"), data)
	require.Equal(t, filepath.Join(d, "keys"), keys)
}

// flatDir builds a directory the way the old -H wrote it
func flatDir(t *testing.T) string {
	d := filepath.Join(MakeTempDir(t), "it's here")
	for _, p := range []string{"O/accounts/A", "P", "keys/O/AB", "keys/A/CD", "creds/O/A"} {
		require.NoError(t, os.MkdirAll(filepath.Join(d, p), 0o700))
	}
	for p, v := range map[string]string{"O/.nsc": "{}", "O/O.jwt": "o", "P/.nsc": "{}", "keys/O/AB/k.nk": "s",
		"creds/O/A/u.creds": "c", ".gitignore": "g", "nsc.json": "{}"} {
		require.NoError(t, os.WriteFile(filepath.Join(d, p), []byte(v), 0o600))
	}
	return d
}

func TestAllDirsFlatLayoutRefused(t *testing.T) {
	d := flatDir(t)
	_, _, _, err := allDirs(d)
	require.ErrorContains(t, err, "uses the old -H layout")
	require.ErrorContains(t, err, filepath.Join(d, "stores"))
	// nothing was moved or created
	require.FileExists(t, filepath.Join(d, "O", "O.jwt"))
	require.NoDirExists(t, filepath.Join(d, "stores"))
}

func TestAllDirsFlatLayoutMovesConvert(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("moves are posix shell commands")
	}
	d := flatDir(t)
	moves, err := flatAllDirsMoves(d, filepath.Join(d, home.StoresSubDirName), filepath.Join(d, home.KeysSubDirName))
	require.NoError(t, err)
	require.NotEmpty(t, moves)
	out, err := exec.Command("/bin/sh", "-ec", strings.Join(moves, "\n")).CombinedOutput()
	require.NoError(t, err, string(out))

	_, _, _, err = allDirs(d)
	require.NoError(t, err)
	for _, p := range []string{"nsc.json", "stores/O/.nsc", "stores/O/O.jwt", "stores/P/.nsc",
		"keys/keys/O/AB/k.nk", "keys/creds/O/A/u.creds", "keys/.gitignore"} {
		require.FileExists(t, filepath.Join(d, p))
	}
	require.NoDirExists(t, filepath.Join(d, "keystore.tmp"))
	require.NoDirExists(t, filepath.Join(d, "creds"))
}

func TestAllDirsFlatLayoutSharedOperatorDir(t *testing.T) {
	// an old nsc let an operator named "creds" share creds/ with the keystore
	d := flatDir(t)
	for p, v := range map[string]string{"creds/.nsc": "{}", "creds/creds.jwt": "c"} {
		require.NoError(t, os.WriteFile(filepath.Join(d, p), []byte(v), 0o600))
	}
	_, _, _, err := allDirs(d)
	require.ErrorContains(t, err, `the operator "creds" shares`)
	require.ErrorContains(t, err, filepath.Join(d, "stores", "creds"))
	require.FileExists(t, filepath.Join(d, "creds", "creds.jwt"))
}

func TestAllDirsFlatLayoutMoveConflicts(t *testing.T) {
	for _, p := range []string{
		"stores/O",     // a target already there
		"stores/.nsc",  // an operator named stores
		"keystore.tmp", // the keystore's staging directory
	} {
		d := flatDir(t)
		if strings.HasSuffix(p, ".nsc") {
			require.NoError(t, os.MkdirAll(filepath.Join(d, "stores"), 0o700))
			require.NoError(t, os.WriteFile(filepath.Join(d, p), []byte("{}"), 0o600))
		} else {
			require.NoError(t, os.MkdirAll(filepath.Join(d, p), 0o700))
		}
		_, _, _, err := allDirs(d)
		require.ErrorContains(t, err, "can't be converted with moves", p)
		require.NotContains(t, err.Error(), "mv ", p)
		require.FileExists(t, filepath.Join(d, "O", "O.jwt"), p)
	}
}

func TestAllDirsPartlyConvertedKeystore(t *testing.T) {
	// keys/ already has the new layout but an old creds/ is still next to
	// it: moving keys/ would nest it in keys/keys/keys
	for _, n := range []string{"keys", "creds"} {
		d := MakeTempDir(t)
		require.NoError(t, os.MkdirAll(filepath.Join(d, "keys", n, "O"), 0o700))
		require.NoError(t, os.MkdirAll(filepath.Join(d, "creds", "O", "A"), 0o700))
		_, _, _, err := allDirs(d)
		require.ErrorContains(t, err, "can't be converted with moves", n)
		require.ErrorContains(t, err, filepath.Join(d, "keys", n), n)
		require.NotContains(t, err.Error(), "mv ", n)
		require.DirExists(t, filepath.Join(d, "keys", n, "O"), n)
	}
}

func TestAllDirsKeystoreOnlyFlat(t *testing.T) {
	// old -H dir with keys but no operator yet (e.g. after a failed add)
	d := MakeTempDir(t)
	require.NoError(t, os.MkdirAll(filepath.Join(d, "keys", "O"), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(d, ".gitignore"), []byte("g"), 0o600))
	_, _, _, err := allDirs(d)
	require.ErrorContains(t, err, "uses the old -H layout")
}

func TestAddOperatorKeystoreFailureLeavesNoOperator(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test can't write to")
	}
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	ks := filepath.Join(ts.Dir, "vault")
	_, err := LoadOrInit(filepath.Join(ts.Dir, "c"), filepath.Join(ts.Dir, "stores"), ks)
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(ks, 0o700))
	require.NoError(t, os.Chmod(ks, 0o500))
	defer os.Chmod(ks, 0o700)

	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "O")
	require.Error(t, err)
	require.NoDirExists(t, filepath.Join(ts.Dir, "stores", "O"), "no operator without its key")

	// once the keystore is writable a retry works
	require.NoError(t, os.Chmod(ks, 0o700))
	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "O")
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(ts.Dir, "stores", "O", "O.jwt"))
}

func TestAddOperatorStoreFailureLeavesNothing(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs a directory the test can't write to")
	}
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	_, err := LoadOrInit(filepath.Join(ts.Dir, "c"), filepath.Join(ts.Dir, "stores"), filepath.Join(ts.Dir, "vault"))
	require.NoError(t, err)
	// an empty operator directory nsc can't write into
	od := filepath.Join(ts.Dir, "stores", "O")
	require.NoError(t, os.MkdirAll(od, 0o700))
	require.NoError(t, os.Chmod(od, 0o500))
	defer os.Chmod(od, 0o700)

	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "O")
	require.Error(t, err)
	ks := store.NewKeyStore("")
	n, err := ks.AllKeys()
	require.NoError(t, err)
	require.Empty(t, n, "the generated key was removed")

	require.NoError(t, os.Chmod(od, 0o700))
	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "O")
	require.NoError(t, err)
}

func TestAllDirsUnrelatedGitignore(t *testing.T) {
	// a .gitignore of the user's own isn't a sign of the old keystore
	d := MakeTempDir(t)
	require.NoError(t, os.WriteFile(filepath.Join(d, ".gitignore"), []byte("g"), 0o600))
	_, _, _, err := allDirs(d)
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(d, ".gitignore"))
}

func TestDirsOverlapWarning(t *testing.T) {
	d := t.TempDir()
	j := func(p ...string) string { return filepath.Join(append([]string{d}, p...)...) }
	for _, tc := range []struct {
		store, keys string
		overlap     bool
	}{
		{j("stores"), j("keys"), false},
		{j("keys"), j("keys2"), false},
		{j("x"), j("x"), true},
		{j("x"), j("x", "keys"), true},
		{j("x", "stores"), j("x"), true},
		{"", j("keys"), false},
	} {
		w := dirsOverlapWarning(tc.store, tc.keys)
		if tc.overlap {
			require.Contains(t, w, "overlap", "%s %s", tc.store, tc.keys)
			// empty directories: nothing to move
			require.Contains(t, w, "Use separate directories")
		} else {
			require.Empty(t, w, "%s %s", tc.store, tc.keys)
		}
	}
	// a keystore elsewhere inside the store can't be moved into the -H layout
	w := dirsOverlapWarning(j("y"), j("y", "vault"))
	require.Contains(t, w, "Use separate directories")
}

func TestDirsOverlapWarningMovesSeparate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("moves are posix shell commands")
	}
	// the store and the keystore in one directory, as an old -H made it
	d := flatDir(t)
	w := dirsOverlapWarning(d, d)
	require.Contains(t, w, "To separate them:")
	_, cmds, ok := strings.Cut(w, "To separate them:\n")
	require.True(t, ok)
	cmds, use, ok := strings.Cut(cmds, "\nthen use -H ")
	require.True(t, ok)
	require.Equal(t, shellQuote(d), use)
	out, err := exec.Command("/bin/sh", "-ec", cmds).CombinedOutput()
	require.NoError(t, err, string(out))

	// now in the -H layout, which no longer overlaps
	cfg, stores, keys, err := allDirs(d)
	require.NoError(t, err)
	require.Equal(t, d, cfg)
	require.Empty(t, dirsOverlapWarning(stores, keys))
	require.FileExists(t, filepath.Join(stores, "O", "O.jwt"))
	require.FileExists(t, filepath.Join(keys, "keys", "O", "AB", "k.nk"))
	require.FileExists(t, filepath.Join(keys, "creds", "O", "A", "u.creds"))
}

func TestOverlappingDirsRefuseOnlyCollidingOperators(t *testing.T) {
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	// the store and the keystore in one directory, as the old -H did
	d := filepath.Join(ts.Dir, "same")
	_, err := LoadOrInit(filepath.Join(ts.Dir, "c"), d, d)
	require.NoError(t, err)

	// key file names only, so a failure can't print a seed
	ks := store.NewKeyStore("")
	keyNames := func() []string {
		n, err := ks.AllKeys()
		require.NoError(t, err)
		sort.Strings(n)
		return n
	}

	_, err = ExecuteCmd(createAddOperatorCmd(), "--name", "O")
	require.NoError(t, err)
	require.FileExists(t, filepath.Join(d, "O", "O.jwt"))
	before := keyNames()
	for _, name := range []string{"keys", "creds"} {
		_, err := ExecuteCmd(createAddOperatorCmd(), "--name", name)
		require.Error(t, err)
		require.Contains(t, err.Error(), "would collide with the keystore")
	}
	require.Equal(t, before, keyNames(), "a refused operator leaves no key behind")
	require.Equal(t, []string{"O"}, GetConfig().ListOperators())
	_, err = ExecuteCmd(createEnvCmd(), "--operator", "O")
	require.NoError(t, err)
	_, err = ExecuteCmd(CreateAddAccountCmd(), "--name", "A")
	require.NoError(t, err)
}

func TestRestoreRefusesCollidingOperator(t *testing.T) {
	src := NewEmptyStore(t)
	defer src.Done(t)
	nscRun(t, "add", "operator", "--name", "keys")
	bk := filepath.Join(t.TempDir(), "bk.json")
	nscRun(t, "backup", "--output", bk)

	// restoring into a store directory that is also the keystore
	ts := NewEmptyStore(t)
	defer ts.Done(t)
	d := filepath.Join(ts.Dir, "same")
	_, err := LoadOrInit(filepath.Join(ts.Dir, "c"), d, d)
	require.NoError(t, err)
	err = nscRunErr(t, "restore", "--allow-inconsistent", bk)
	require.Contains(t, err.Error(), "would collide with the keystore")
	require.Empty(t, GetConfig().ListOperators())

	// a separate keystore is fine
	_, err = LoadOrInit(filepath.Join(ts.Dir, "c2"), filepath.Join(ts.Dir, "stores2"), filepath.Join(ts.Dir, "keys2"))
	require.NoError(t, err)
	nscRun(t, "restore", bk)
	require.Equal(t, []string{"keys"}, GetConfig().ListOperators())
}
