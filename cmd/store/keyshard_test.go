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

	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/internal/fips"
	"github.com/stretchr/testify/require"
)

// newShardKeyStore returns a keystore in a temp dir, restoring KeyStorePath
// when the test ends.
func newShardKeyStore(t *testing.T) KeyStore {
	t.Helper()
	old := KeyStorePath
	t.Cleanup(func() { KeyStorePath = old })
	KeyStorePath = t.TempDir()
	return NewKeyStore("shard_test")
}

// newKey creates a key, returning it with its id, public key and seed.
func newKey(t *testing.T, prefix nkeys.PrefixByte, alg nkeys.Alg) (kp nkeys.KeyPair, id string, pub string, seed []byte) {
	t.Helper()
	seed, pub, kp = CreateTestNKey(t, func() (nkeys.KeyPair, error) { return nkeys.CreatePairWithAlg(prefix, alg) })
	id, err := kp.ID()
	require.NoError(t, err)
	return kp, id, pub, seed
}

func TestKeyStore_FilesEveryRoleAndAlgorithm(t *testing.T) {
	ks := newShardKeyStore(t)

	// the directory under the kind before the shard, "" for classical keys
	pqDirs := map[nkeys.Alg]string{
		nkeys.AlgEd25519:      "",
		nkeys.AlgX25519:       "",
		nkeys.AlgMLDSA44:      "PQ2",
		nkeys.AlgMLDSA65:      "PQ3",
		nkeys.AlgMLDSA87:      "PQ5",
		nkeys.AlgXWingMLDSA44: "PQW",
	}
	type combo struct {
		prefix nkeys.PrefixByte
		alg    nkeys.Alg
	}
	var combos []combo
	for _, p := range []nkeys.PrefixByte{nkeys.PrefixByteOperator, nkeys.PrefixByteAccount, nkeys.PrefixByteUser, nkeys.PrefixByteServer, nkeys.PrefixByteCluster} {
		for _, a := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87} {
			combos = append(combos, combo{p, a})
		}
	}
	combos = append(combos, combo{nkeys.PrefixByteCurve, nkeys.AlgX25519}, combo{nkeys.PrefixByteCurve, nkeys.AlgXWingMLDSA44})

	for _, c := range combos {
		t.Run(c.prefix.String()+"/"+c.alg.String(), func(t *testing.T) {
			if c.alg == nkeys.AlgX25519 && fips.Enforced() {
				t.Skip("x25519 is not allowed in fips 140-only mode")
			}
			kp, id, pub, _ := newKey(t, c.prefix, c.alg)

			want := filepath.Join(KeyStorePath, KeysDir, id[0:1], id[1:3], id+NKeyExtension)
			if dir := pqDirs[c.alg]; dir != "" {
				want = filepath.Join(KeyStorePath, KeysDir, id[0:1], dir, id[4:6], id+NKeyExtension)
			}

			fp, err := ks.Store(kp)
			require.NoError(t, err)
			require.Equal(t, want, fp)
			require.FileExists(t, want)

			// found by id and by full public key
			for _, k := range []string{id, pub} {
				require.Equal(t, want, ks.GetKeyPath(k))
				require.True(t, ks.HasPrivateKey(k))
			}
			keys, err := ks.AllKeys()
			require.NoError(t, err)
			require.Contains(t, keys, id)
		})
	}
}

func TestKeyRelPath_UnknownAlgorithm(t *testing.T) {
	// an algorithm this build doesn't know is filed by the same rule
	require.Equal(t, filepath.FromSlash("O/PQ4/QA/OPQ4QABCDEFG.nk"), keyRelPath("OPQ4QABCDEFG"))
}

func TestKeyStore_BadKeys(t *testing.T) {
	ks := newShardKeyStore(t)

	// a file outside the keystore that a crafted key could name
	_, _, _, seed := newKey(t, nkeys.PrefixByteUser, nkeys.AlgEd25519)
	outside := filepath.Join(KeyStorePath, "x.nk")
	require.NoError(t, os.WriteFile(outside, seed, 0o600))

	for _, k := range []string{
		"",
		"A",
		"AB",
		"not a key",
		"apq2qhpesb",
		"A..//../../x",
		"APQ/../../x",
		"A/../../x",
		`APQ2Q\..\..\x`,
	} {
		require.Empty(t, ks.GetKeyPath(k), k)
		require.False(t, ks.HasPrivateKey(k), k)
		_, err := ks.GetKeyPair(k)
		require.Error(t, err, k)
		require.NoError(t, ks.Remove(k), k)
	}
	require.FileExists(t, outside)

	// a well formed key that isn't stored is just not found
	_, mid, _, _ := newKey(t, nkeys.PrefixByteAccount, nkeys.AlgMLDSA44)
	require.NotEmpty(t, ks.GetKeyPath(mid))
	require.False(t, ks.HasPrivateKey(mid))
	require.NoError(t, ks.Remove(mid))
}

func TestKeyStore_KeyFileMustHoldItsSeed(t *testing.T) {
	ks := newShardKeyStore(t)

	for _, alg := range []nkeys.Alg{nkeys.AlgEd25519, nkeys.AlgMLDSA44} {
		_, _, otherPub, otherSeed := newKey(t, nkeys.PrefixByteAccount, alg)
		kp, id, pub, seed := newKey(t, nkeys.PrefixByteAccount, alg)
		fp, err := ks.Store(kp)
		require.NoError(t, err)

		changed := append([]byte{}, seed...)
		if changed[20] == 'A' {
			changed[20] = 'B'
		} else {
			changed[20] = 'A'
		}

		for _, tt := range []struct {
			name string
			data []byte
			ok   bool
		}{
			{"seed", seed, true},
			{"seed and newline", append(append([]byte{}, seed...), '\n'), true},
			{"garbage", []byte("not a seed"), false},
			{"empty", []byte{}, false},
			{"truncated", seed[:len(seed)-5], false},
			{"changed character", changed, false},
			{"another key's seed", otherSeed, false},
			{"another key's public key", []byte(otherPub), false},
			{"its own public key", []byte(pub), false},
		} {
			t.Run(alg.String()+"/"+tt.name, func(t *testing.T) {
				require.NoError(t, os.WriteFile(fp, tt.data, 0o600))
				got, err := ks.GetKeyPair(id)
				if tt.ok {
					require.NoError(t, err)
					require.True(t, Match(id, got))
				} else {
					require.Error(t, err)
					require.Nil(t, got)
				}
				require.Equal(t, tt.ok, ks.HasPrivateKey(id))
			})
		}
	}
}

func TestKeyStore_RemoveCleansUpEmptyDirs(t *testing.T) {
	ks := newShardKeyStore(t)
	kindDir := filepath.Join(KeyStorePath, KeysDir, "U")

	// two PQ keys of one algorithm in different shards, and an ed25519 key
	var pq []string
	for len(pq) < 2 {
		kp, id, _, _ := newKey(t, nkeys.PrefixByteUser, nkeys.AlgMLDSA44)
		if len(pq) == 1 && pq[0][4:6] == id[4:6] {
			continue
		}
		_, err := ks.Store(kp)
		require.NoError(t, err)
		pq = append(pq, id)
	}
	ed, edID, _, _ := newKey(t, nkeys.PrefixByteUser, nkeys.AlgEd25519)
	_, err := ks.Store(ed)
	require.NoError(t, err)

	// the first key's shard goes, the shared algorithm dir stays
	require.NoError(t, ks.Remove(pq[0]))
	require.NoDirExists(t, filepath.Dir(ks.GetKeyPath(pq[0])))
	require.DirExists(t, filepath.Join(kindDir, "PQ2"))
	require.True(t, ks.HasPrivateKey(pq[1]))

	// the last PQ key takes the algorithm dir with it, other keys stay
	require.NoError(t, ks.Remove(pq[1]))
	require.NoDirExists(t, filepath.Join(kindDir, "PQ2"))
	require.True(t, ks.HasPrivateKey(edID))

	// the kind dir itself is kept
	require.NoError(t, ks.Remove(edID))
	entries, err := os.ReadDir(kindDir)
	require.NoError(t, err)
	require.Empty(t, entries)
}
