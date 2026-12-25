// Copyright 2018-2022 The NATS Authors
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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/mitchellh/go-homedir"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nuid"

	"github.com/nats-io/nsc/v2/home"
)

var NscNotGitIgnore bool

const NKeysPathEnv = "NKEYS_PATH"
const NKeyExtension = ".nk"
const CredsExtension = ".creds"
const CredsDir = "creds"
const KeysDir = "keys"

var KeyStorePath string

type NamedKey struct {
	Name string
	KP   nkeys.KeyPair
}

func GetKeysDir() string {
	if KeyStorePath == "" {
		// this shouldn't happen as the variable is initialized
		// when the nsc tool starts, but old tests that
		// depended on this being calculated by the environment
		// might trigger
		KeyStorePath = home.NscDataHome(home.KeysSubDirName)
	}
	return KeyStorePath
}

// Resolve a key value provided as a flag - value could be an actual nkey or a path to an nkey
func ResolveKey(value string) (nkeys.KeyPair, error) {
	if value == "" {
		return nil, nil
	}
	d := []byte(value)
	kp, err := resolveAsKey(d)
	if err != nil {
		kp, err = keyFromFile(value)
		if err != nil {
			return nil, err
		}
	}
	return kp, nil
}

type KeyStore struct {
	Env string
}

func NewKeyStore(environmentName string) KeyStore {
	return KeyStore{Env: environmentName}
}

func IsOldKeyRing(dir string) (bool, error) {
	var err error
	dir, err = homedir.Expand(dir)
	if err != nil {
		return false, err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return false, err
	}
	isOld := false
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if info == nil && err != nil {
			return err
		}
		// breakout if we determined we have old keyring
		if isOld {
			return filepath.SkipDir
		}
		// make the path relative to ease parsing
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		// this is the keys/creds dir - ignore them
		if (rel == KeysDir || rel == CredsDir) && info.IsDir() {
			// walking new dirs
			return filepath.SkipDir
		}
		// if we find a key/creds file outside of the expected place
		// we have the old structure
		ext := filepath.Ext(path)
		if ext == NKeyExtension || ext == CredsExtension {
			isOld = true
			return filepath.SkipDir
		}
		return nil
	})
	if err != nil && err != filepath.SkipDir {
		return false, err
	}
	return isOld, nil
}

func KeysNeedMigration() (bool, error) {
	dir := GetKeysDir()
	ok, err := dirExists(dir)
	if err != nil || !ok {
		return false, err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	if len(entries) == 0 {
		return false, nil
	}
	return IsOldKeyRing(dir)
}

func Migrate() (string, error) {
	dir := GetKeysDir()
	// make a new directory next to it
	name := nuid.Next()
	to := filepath.Join(filepath.Dir(dir), name)

	if err := makeKeyStore(to); err != nil {
		return "", err
	}
	// migrate the keys and creds
	_, _, err := migrateKeyStore(dir, to)
	if err != nil {
		return "", err
	}
	// rename the old dir
	old := filepath.Join(filepath.Dir(dir), filepath.Base(dir)+"_"+name)
	if err := os.Rename(dir, old); err != nil {
		return "", err
	}
	// rename new
	if err := os.Rename(to, dir); err != nil {
		return "", err
	}
	return old, nil
}

// WalkPath is filepath.Walk, except that a root that is a symlink is followed.
// Paths passed to fn are under root, not under the directory it links to.
func WalkPath(root string, fn filepath.WalkFunc) error {
	target, err := filepath.EvalSymlinks(root)
	if err != nil {
		// let filepath.Walk report a root that is missing or can't be read
		target = root
	}
	return filepath.Walk(target, func(path string, info os.FileInfo, err error) error {
		rel, rerr := filepath.Rel(target, path)
		if rerr != nil {
			return rerr
		}
		return fn(filepath.Join(root, rel), info, err)
	})
}

func (k *KeyStore) AllKeys() ([]string, error) {
	var keys []string
	err := WalkPath(GetKeysDir(), func(src string, info os.FileInfo, err error) error {
		ext := filepath.Ext(src)
		switch ext {
		case NKeyExtension:
			n := filepath.Base(src)
			keys = append(keys, n[:len(n)-3])
		}
		return nil
	})
	return keys, err
}

func (k *KeyStore) credsName(n string) string {
	return fmt.Sprintf("%s%s", n, CredsExtension)
}

func (k *KeyStore) CalcAccountCredsDir(account string) string {
	return filepath.Join(GetKeysDir(), CredsDir, k.Env, account)
}

func (k *KeyStore) CalcUserCredsPath(account string, user string) string {
	return filepath.Join(GetKeysDir(), CredsDir, k.Env, account, k.credsName(user))
}

func (k *KeyStore) GetUserCredsPath(account string, user string) string {
	fp := k.CalcUserCredsPath(account, user)
	if _, err := os.Stat(fp); err != nil {
		return ""
	}
	return fp
}

func (k *KeyStore) MaybeStoreUserCreds(account string, user string, data []byte) (string, error) {
	kp, err := ExtractSeed(string(data))
	if err != nil {
		return "", fmt.Errorf("unable to store user creds file - error reading creds data: %w", err)
	}

	pk, err := kp.ID()
	if err != nil {
		return "", fmt.Errorf("unable to get the public key from the seed in the creds: %w", err)
	}

	_, err = k.GetKeyPair(pk)
	if os.IsNotExist(err) {
		return "", errors.New("unable to store creds file - user's seed file is not in the keystore")
	}
	if err != nil {
		return "", fmt.Errorf("unable to store creds file - error examining user's seed file: %w", err)
	}

	fp := k.CalcUserCredsPath(account, user)
	dir := filepath.Dir(fp)
	if err := MaybeMakeDir(dir); err != nil {
		return "", err
	}

	return fp, os.WriteFile(fp, data, 0600)
}

// CanonicalKeyID normalizes a full encoded NKey public key to its canonical short ID.
// For classical Ed25519/X25519 keys this returns the key unchanged; for post-quantum
// full public keys it derives the short hash ID. If pubkey is already a canonical ID
// or is not a full public key, it is returned unchanged.
func CanonicalKeyID(pubkey string) string {
	if pubkey == "" {
		return ""
	}
	if id, err := nkeys.IDFromPublicKey(pubkey); err == nil {
		return id
	}
	return pubkey
}

func keypath(kp nkeys.KeyPair) (string, error) {
	id, err := kp.ID()
	if err != nil {
		return "", err
	}
	return GetKeyPath(id), nil
}

func makeKeyStore(dir string) error {
	if err := MaybeMakeDir(filepath.Join(dir, KeysDir)); err != nil {
		return err
	}
	if err := MaybeMakeDir(filepath.Join(dir, CredsDir)); err != nil {
		return err
	}
	if err := AddGitIgnore(dir); err != nil {
		return err
	}
	return nil
}

func (k *KeyStore) GetKeyPath(pubkey string) string {
	return GetKeyPath(pubkey)
}

func GetKeyPath(pubkey string) string {
	return keyPathForID(CanonicalKeyID(pubkey))
}

func keyPathForID(id string) string {
	rel := keyRelPath(id)
	if rel == "" {
		return ""
	}
	return filepath.Join(GetKeysDir(), KeysDir, rel)
}

// keyRelPath is the path of a key under the keys directory. Every directory is
// a run of characters from the start of the id, so the path can be read off
// the id:
//
//	ed25519:      <kind>/<id[1:3]>/<id>.nk           A/CX/ACX....nk
//	post-quantum: <kind>/PQ<alg>/<id[4:6]>/<id>.nk   A/PQ2/QH/APQ2QH....nk
//
// A post-quantum id starts with <kind>PQ<alg>, the same for every key of a
// kind and algorithm, so it gets a directory of its own and the shard is the
// two characters after it. The second character of an ed25519 key is never
// 'P'. The id is only sliced, not decoded, so ids of algorithms this build
// doesn't know are placed by the same rule. Anything that isn't base32 has no
// path, so a lookup can't reach outside the keystore; the charset is checked
// by hand because the nkeys validators also check the checksum, which would
// reject ids of algorithms this build doesn't know.
func keyRelPath(id string) string {
	if len(id) < 3 || !isBase32(id) {
		return ""
	}
	if len(id) > 6 && id[1:3] == "PQ" {
		return filepath.Join(id[0:1], id[1:4], id[4:6], id+NKeyExtension)
	}
	return filepath.Join(id[0:1], id[1:3], id+NKeyExtension)
}

// isBase32 reports whether s only has the characters of an encoded nkey.
func isBase32(s string) bool {
	for _, c := range s {
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func (k *KeyStore) GetKeyPair(pubkey string) (nkeys.KeyPair, error) {
	id := CanonicalKeyID(pubkey)
	fp := keyPathForID(id)
	if fp == "" {
		return nil, fmt.Errorf("invalid key %q", pubkey)
	}
	kp, err := k.Read(fp)
	if err != nil || kp == nil {
		return kp, err
	}
	// the file must hold the seed of the key it is named after
	if kid, err := kp.ID(); err != nil || kid != id {
		return nil, fmt.Errorf("key file %#q does not hold the key %q", fp, id)
	}
	if _, err := kp.Seed(); err != nil {
		return nil, fmt.Errorf("key file %#q does not hold a seed", fp)
	}
	return kp, nil
}

func (k *KeyStore) GetPublicKey(pubkey string) (string, error) {
	return k.getPublicKey(k.GetKeyPair(pubkey))
}

func (k *KeyStore) HasPrivateKey(pubkey string) bool {
	kp, err := k.GetKeyPair(pubkey)
	return kp != nil && err == nil
}

func (k *KeyStore) GetSeed(pubkey string) (string, error) {
	return k.getSeed(k.GetKeyPair(pubkey))
}

func (k *KeyStore) getPublicKey(kp nkeys.KeyPair, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if kp == nil {
		return "", errors.New("key not found")
	}
	return kp.PublicKey()
}

func (k *KeyStore) getSeed(kp nkeys.KeyPair, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if kp == nil {
		return "", errors.New("key not found")
	}
	d, err := kp.Seed()
	if err != nil {
		return "", err
	}
	return string(d), nil
}

func (k *KeyStore) Remove(pubkey string) error {
	kp := GetKeyPath(pubkey)
	if kp == "" {
		return nil
	}
	_, err := os.Stat(kp)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if err := os.Remove(kp); err != nil {
		return err
	}
	// remove the directories the key leaves empty, up to its kind directory;
	// removing a directory that isn't empty fails, which ends the walk
	root := filepath.Join(GetKeysDir(), KeysDir)
	for pd := filepath.Dir(kp); filepath.Dir(pd) != root; pd = filepath.Dir(pd) {
		if os.Remove(pd) != nil {
			break
		}
	}
	return nil
}

func AddGitIgnore(dir string) error {
	if NscNotGitIgnore {
		return nil
	}
	if dir != "" {
		_, err := os.Stat(dir)
		if err != nil {
			return nil
		}
		ignoreFile := filepath.Join(dir, ".gitignore")
		_, err = os.Stat(ignoreFile)
		if os.IsNotExist(err) {
			d := `# ignore all nk files 
**/*.nk

# ignore all creds files
**/*.creds
`
			return os.WriteFile(ignoreFile, []byte(d), 0600)
		}
	}
	return nil
}

func (k *KeyStore) Store(kp nkeys.KeyPair) (string, error) {
	return StoreKey(kp)
}

func StoreKey(kp nkeys.KeyPair) (string, error) {
	if err := makeKeyStore(GetKeysDir()); err != nil {
		return "", err
	}
	fp, err := keypath(kp)
	if err != nil {
		return "", err
	}

	seed, err := kp.Seed()
	if err != nil {
		return "", fmt.Errorf("error reading seed from nkey: %v", err)
	}

	if err := MaybeMakeDir(filepath.Dir(fp)); err != nil {
		return "", err
	}

	_, err = os.Stat(fp)
	if err != nil {
		if os.IsNotExist(err) {
			err := os.WriteFile(fp, seed, 0600)
			if err != nil {
				return "", fmt.Errorf("error writing %#q: %w", fp, err)
			}
			return fp, nil
		}
	}

	d, err := os.ReadFile(fp)
	if err != nil {
		return "", fmt.Errorf("error reading %#q: %w", fp, err)
	}
	if string(d) != string(seed) {
		return "", fmt.Errorf("key %#q already exists and is different", fp)
	}
	return fp, err
}

func (k *KeyStore) Read(path string) (nkeys.KeyPair, error) {
	return keyFromFile(path)
}

func Match(pubkey string, kp nkeys.KeyPair) bool {
	if kp == nil || pubkey == "" {
		return false
	}
	if id, err := kp.ID(); err == nil && (pubkey == id || CanonicalKeyID(pubkey) == id) {
		return true
	}
	pk, err := kp.PublicKey()
	if err != nil {
		return false
	}
	return pubkey == pk
}

func dataFromFile(path string) ([]byte, error) {
	var err error
	path, err = homedir.Expand(path)
	if err != nil {
		return nil, err
	}
	path, err = filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		} else {
			return nil, err
		}
	}
	return os.ReadFile(path)
}

func keyFromFile(path string) (nkeys.KeyPair, error) {
	var err error

	// value could be a ~/ expand it
	path, err = homedir.Expand(path)
	if err != nil {
		return nil, err
	}
	d, err := dataFromFile(path)
	if err != nil {
		return nil, err
	}
	kp, err := resolveAsKey(d)
	if err != nil {
		return nil, err
	}
	return kp, nil
}

func resolveAsKey(d []byte) (nkeys.KeyPair, error) {
	if d == nil {
		return nil, nil
	}
	kp, err := nkeys.FromSeed(d)
	if err == nil {
		return kp, nil
	}

	kp, err = nkeys.FromPublicKey(string(d))
	if err == nil {
		return kp, nil
	}
	return kp, err
}

type NKeyFactory func() (nkeys.KeyPair, error)

type KeyTypeFn func(string) bool

func KeyPairTypeOk(kind nkeys.PrefixByte, kp nkeys.KeyPair) bool {
	if kp == nil {
		return false
	}
	return nkeys.CompatibleKeyPair(kp, kind) == nil
}

// IsFullPublicKey reports whether key is a valid encoded full public key of the given kind.
func IsFullPublicKey(kind nkeys.PrefixByte, key string) bool {
	var f KeyTypeFn
	switch kind {
	case nkeys.PrefixByteAccount:
		f = nkeys.IsValidPublicAccountKey
	case nkeys.PrefixByteCluster:
		f = nkeys.IsValidPublicClusterKey
	case nkeys.PrefixByteOperator:
		f = nkeys.IsValidPublicOperatorKey
	case nkeys.PrefixByteServer:
		f = nkeys.IsValidPublicServerKey
	case nkeys.PrefixByteUser:
		f = nkeys.IsValidPublicUserKey
	case nkeys.PrefixByteCurve:
		f = nkeys.IsValidPublicCurveKey
	default:
		return false
	}
	return f(key)
}

// IsKeyID reports whether key is a valid canonical key ID of the given kind
// (an Ed25519/X25519 public key or a post-quantum hash ID).
func IsKeyID(kind nkeys.PrefixByte, key string) bool {
	return nkeys.IsValidID(key) && nkeys.Prefix(key) == kind
}

// IsPublicKey reports whether key is either a valid full public key or a valid
// canonical key ID of the given kind.
func IsPublicKey(kind nkeys.PrefixByte, key string) bool {
	return IsFullPublicKey(kind, key) || IsKeyID(kind, key)
}

// PubKeyType returns the role prefix of a valid full public key or canonical key ID.
func PubKeyType(pk string) (nkeys.PrefixByte, error) {
	if nkeys.IsValidPublicKey(pk) || nkeys.IsValidID(pk) {
		return nkeys.Prefix(pk), nil
	}
	return 0, fmt.Errorf("unsupported key type")
}

func KeyType(kp nkeys.KeyPair) (nkeys.PrefixByte, error) {
	id, err := kp.ID()
	if err != nil {
		return 0, err
	}
	return PubKeyType(id)
}

func dirExists(fp string) (bool, error) {
	fi, err := os.Stat(fp)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if fi.IsDir() {
		return true, nil
	} else {
		return false, fmt.Errorf("%#q is not a directory", fp)
	}
}

func migrateKeyStore(ksroot string, to string) (keys []string, creds []string, err error) {
	if err := MaybeMakeDir(to); err != nil {
		return nil, nil, err
	}
	if err := MaybeMakeDir(filepath.Join(to, "keys")); err != nil {
		return nil, nil, err
	}
	if err := MaybeMakeDir(filepath.Join(to, "creds")); err != nil {
		return nil, nil, err
	}

	err = filepath.Walk(ksroot, func(src string, info os.FileInfo, err error) error {
		ext := filepath.Ext(src)
		switch ext {
		case NKeyExtension:
			fp, err := migrateKey(src, to)
			if err != nil {
				return err
			}
			if fp == "" {
				return nil
			}
			keys = append(keys, fp)
		case CredsExtension:
			fp, err := migrateCreds(ksroot, src, to)
			if err != nil {
				return err
			}
			if fp == "" {
				return nil
			}
			creds = append(creds, fp)
		}
		return nil
	})
	return keys, creds, err
}

func migrateKey(src string, to string) (string, error) {
	if filepath.Ext(src) == NKeyExtension {
		d, err := dataFromFile(src)
		if err != nil {
			return "", fmt.Errorf("error processing %#q: %w", src, err)
		}
		kp, err := nkeys.FromSeed(d)
		if err != nil {
			return "", fmt.Errorf("error processing %#q: %w", src, err)
		}

		id, err := kp.ID()
		if err != nil {
			return "", fmt.Errorf("error processing %#q: %v", src, err)
		}
		rel := keyRelPath(id)
		if rel == "" {
			return "", fmt.Errorf("error processing %#q: invalid key id", src)
		}
		fp := filepath.Join(to, "keys", rel)
		if err := MaybeMakeDir(filepath.Dir(fp)); err != nil {
			return "", err
		}
		return fp, Write(fp, d)
	}
	return "", nil
}

func relCredsPath(ksroot string, p string) (string, error) {
	// old creds are expected as:
	// <op>/accounts/<actname>/users/<un>.creds
	// new creds are found:
	// creds/<op>/<actname>/<un>.creds
	rel, err := filepath.Rel(ksroot, p)
	if err != nil {
		return "", err
	}
	a := strings.Split(rel, string(os.PathSeparator))
	if len(a) == 4 && a[0] == CredsDir {
		// this is a file in the current format
		return rel, nil
	}
	if len(a) == 5 {
		return filepath.Join(CredsDir, a[0], a[2], a[4]), nil
	}
	return "", fmt.Errorf("unexpected creds filepath len of %d: %#q", len(a), rel)

}

func migrateCreds(ksroot string, src string, to string) (string, error) {
	if filepath.Ext(src) == CredsExtension {
		d, err := dataFromFile(src)
		if err != nil {
			return "", fmt.Errorf("error processing %#q: %w", src, err)
		}

		rel, err := relCredsPath(ksroot, src)
		if err != nil {
			return "", err
		}

		to := filepath.Join(to, rel)
		if err := MaybeMakeDir(filepath.Dir(to)); err != nil {
			return "", err
		}

		return to, Write(to, d)
	}
	return "", nil
}

func MaybeMakeDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil && os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("error creating %#q: %w", dir, err)
		}
	} else if err != nil {
		return fmt.Errorf("error stat'ing %#q: %w", dir, err)
	} else if !fi.IsDir() {
		return fmt.Errorf("%#q already exists and it is not a dir", dir)
	}
	return nil
}

func Write(name string, data []byte) error {
	if err := MaybeMakeDir(filepath.Dir(name)); err != nil {
		return err
	}
	return os.WriteFile(name, data, 0600)
}

// ExtractSeedText returns the seed text from s. It removes the decoration of a
// seed file if there is one. It does not decode the seed.
func ExtractSeedText(s string) string {
	lines := strings.Split(s, "\n")
	// tolerate crlf line endings and indentation
	for i, v := range lines {
		lines[i] = strings.TrimSpace(v)
	}
	start := -1
	end := -1
	for i, v := range lines {
		if strings.HasPrefix(v, "-----BEGIN ") && strings.HasSuffix(v, " SEED-----") {
			start = i + 1
			continue
		}
		if strings.HasPrefix(v, "------END ") && strings.HasSuffix(v, " SEED------") {
			end = i
			break
		}
	}

	if start != -1 && end != -1 {
		lines := lines[start:end]
		s = strings.Join(lines, "")
	}
	return strings.TrimSpace(s)
}

func ExtractSeed(s string) (nkeys.KeyPair, error) {
	return nkeys.FromSeed([]byte(ExtractSeedText(s)))
}

func AbbrevHomePaths(fp string) string {
	h, err := homedir.Dir()
	if err != nil {
		return fp
	}
	if strings.HasPrefix(fp, h) {
		return strings.Replace(fp, h, "~", 1)
	}
	return fp
}
