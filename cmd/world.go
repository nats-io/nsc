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

// world.go holds the on-disk format shared by `nsc backup` and `nsc restore`:
// one file with a store section (every JWT, the structure and key references)
// and, unless keys were omitted, a keys section (seeds keyed by id). It also
// holds the checks both commands run before writing anything.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
)

const (
	// worldType names the format and its version, in the io.nats.* style of
	// the JetStream API types; a breaking change is a new vN
	worldType       = "io.nats.nsc.v1"
	worldTypePrefix = "io.nats.nsc."

	sectionStore = "store"
	sectionKeys  = "keys"

	encryptionNone = "none"

	roleIdentity = "identity"
	roleSigning  = "signing"
	roleScoped   = "scoped-signing"
	roleXKey     = "xkey"

	availabilityOffline = "offline"
	availabilityManaged = "managed"
	// the backup was made with --no-keys
	availabilityOmitted = "omitted"

	issueMeta            = "meta"
	issueKeyRefs         = "key-refs"
	issueSignature       = "signature"
	issueIssuer          = "issuer"
	issueUnreferencedKey = "unreferenced-key"
	issueMissingSeed     = "missing-seed"
	issueInvalidSeed     = "invalid-seed"
)

var roleOrder = map[string]int{roleIdentity: 0, roleSigning: 1, roleScoped: 2, roleXKey: 3}

type worldFile struct {
	Type      string         `json:"type"`
	ID        string         `json:"id"`
	Revision  int64          `json:"revision"`
	Created   time.Time      `json:"created"`
	Generator worldGenerator `json:"generator"`
	Contains  []string       `json:"contains"`
	// problems the backup was made in spite of (--allow-inconsistent). It is
	// informational: restore runs its own checks.
	Inconsistencies []worldIssue `json:"inconsistencies,omitempty"`
	Store           *worldStore  `json:"store,omitempty"`
	Keys            *worldKeys   `json:"keys,omitempty"`
}

type worldIssue struct {
	Kind   string `json:"kind"`
	Entity string `json:"entity"`
	Detail string `json:"detail"`
}

type worldGenerator struct {
	Tool    string `json:"tool"`
	Version string `json:"version,omitempty"`
}

type worldStore struct {
	Context   worldContext    `json:"context"`
	Operators []worldOperator `json:"operators"`
}

type worldContext struct {
	Operator string `json:"operator,omitempty"`
	Account  string `json:"account,omitempty"`
}

type worldClaimInfo struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	Iss  string `json:"iss"`
	Iat  int64  `json:"iat"`
	Exp  int64  `json:"exp"`
	Jti  string `json:"jti,omitempty"`
}

type worldOperator struct {
	worldClaimInfo
	StrictSigningKeys bool           `json:"strict_signing_keys"`
	SystemAccount     string         `json:"system_account,omitempty"`
	JWT               string         `json:"jwt"`
	Keys              []worldKeyRef  `json:"keys"`
	Nsc               *worldNsc      `json:"nsc,omitempty"`
	Accounts          []worldAccount `json:"accounts"`
}

type worldNsc struct {
	Dir     string          `json:"dir"`
	Managed bool            `json:"managed"`
	Meta    json.RawMessage `json:"meta"`
}

type worldAccount struct {
	worldClaimInfo
	SystemAccount     bool          `json:"system_account"`
	StrictSigningKeys bool          `json:"strict_signing_keys"`
	JWT               string        `json:"jwt"`
	Keys              []worldKeyRef `json:"keys"`
	Users             []worldUser   `json:"users"`
}

type worldUser struct {
	worldClaimInfo
	IssuerAccount string        `json:"issuer_account,omitempty"`
	JWT           string        `json:"jwt"`
	Keys          []worldKeyRef `json:"keys"`
	// FromCreds marks a user the store didn't have, backed up from its creds file
	FromCreds bool `json:"from_creds,omitempty"`
}

type worldKeyRef struct {
	ID               string `json:"id"`
	Alg              string `json:"alg"`
	Role             string `json:"role"`
	Subject          bool   `json:"subject,omitempty"`
	PreviousIdentity bool   `json:"previous_identity,omitempty"`
	Availability     string `json:"availability,omitempty"`
	Impact           string `json:"impact,omitempty"`
}

// worldKeys holds the seeds. NotReferenced are keystore keys no operator in
// NotReferencedScope (the store directory scanned) references; they are kept
// as a record only and never checked against the store.
type worldKeys struct {
	Encryption         string     `json:"encryption"`
	Keys               []worldKey `json:"keys"`
	NotReferenced      []worldKey `json:"not_referenced,omitempty"`
	NotReferencedScope string     `json:"not_referenced_scope,omitempty"`
}

// newWorldKey is the keys-section entry for a key pair holding a seed
func newWorldKey(id string, kp nkeys.KeyPair) (*worldKey, error) {
	seed, err := kp.Seed()
	if err != nil {
		return nil, err
	}
	return &worldKey{ID: id, Alg: kp.Algorithm().String(), Seed: string(seed)}, nil
}

// all is every seed in the section, referenced or not
func (k *worldKeys) all() []worldKey {
	return slices.Concat(k.Keys, k.NotReferenced)
}

type worldKey struct {
	ID        string   `json:"id"`
	Alg       string   `json:"alg"`
	Seed      string   `json:"seed"`
	Operators []string `json:"operators,omitempty"`
}

// parseUnverified decodes a token without verifying it, as the expected claim
// type. The token is returned too, so its signature can be checked without
// decoding it again.
func parseUnverified[T jwt.Claims](token string) (T, *jwt.UnverifiedToken, error) {
	var zero T
	ut, err := jwt.ParseUnverified(strings.TrimSpace(token))
	if err != nil {
		return zero, nil, err
	}
	c, ok := ut.UnverifiedClaims().(T)
	if !ok {
		return zero, nil, fmt.Errorf("unexpected claim type %q", ut.Type())
	}
	return c, ut, nil
}

func keyAlg(key string) string {
	return nkeys.Algorithm(key).String()
}

func claimInfo(name string, c *jwt.ClaimsData) worldClaimInfo {
	return worldClaimInfo{Name: name, ID: c.Subject, Iss: c.Issuer, Iat: c.IssuedAt, Exp: c.Expires, Jti: c.ID}
}

// identityKey is the key currently identifying an entity: the post-quantum
// public_key when set, otherwise the subject
func identityKey(subject string, publicKey string) string {
	if publicKey != "" {
		return publicKey
	}
	return subject
}

func newKeyRef(key string, role string) worldKeyRef {
	return worldKeyRef{ID: store.CanonicalKeyID(key), Alg: keyAlg(key), Role: role}
}

// operatorKeyRefs derives the key references of an operator from its claims
func operatorKeyRefs(oc *jwt.OperatorClaims) []worldKeyRef {
	refs := []worldKeyRef{newKeyRef(identityKey(oc.Subject, oc.PublicKey), roleIdentity)}
	for _, sk := range oc.SigningKeys {
		refs = append(refs, newKeyRef(sk, roleSigning))
	}
	sortKeyRefs(refs)
	return refs
}

// accountKeyRefs derives the key references of an account from its claims
func accountKeyRefs(ac *jwt.AccountClaims) []worldKeyRef {
	identity := newKeyRef(identityKey(ac.Subject, ac.PublicKey), roleIdentity)
	refs := []worldKeyRef{identity}
	if identity.ID == ac.Subject {
		refs[0].Subject = true
	}
	for sk, scope := range ac.SigningKeys {
		role := roleSigning
		if scope != nil {
			role = roleScoped
		}
		r := newKeyRef(sk, role)
		if r.ID == ac.Subject {
			// the account id is no longer the identity: it was rotated and kept as a signing key
			r.Subject = true
			r.PreviousIdentity = identity.ID != ac.Subject
		}
		refs = append(refs, r)
	}
	if ac.Authorization.XKey != "" {
		refs = append(refs, newKeyRef(ac.Authorization.XKey, roleXKey))
	}
	sortKeyRefs(refs)
	return refs
}

func userKeyRefs(uc *jwt.UserClaims) []worldKeyRef {
	return []worldKeyRef{newKeyRef(identityKey(uc.Subject, uc.PublicKey), roleIdentity)}
}

func sortKeyRefs(refs []worldKeyRef) {
	sort.Slice(refs, func(i, j int) bool {
		if oi, oj := roleOrder[refs[i].Role], roleOrder[refs[j].Role]; oi != oj {
			return oi < oj
		}
		return refs[i].ID < refs[j].ID
	})
}

// keyImpact says what can't be done while a key's seed is not available
func keyImpact(kind string, name string, ref worldKeyRef, strict bool, signers int) string {
	switch kind {
	case "operator":
		if ref.Role == roleIdentity {
			if signers > 0 {
				return fmt.Sprintf("can't edit operator %s; accounts can still be signed by its signing keys - recover with nsc reissue operator", name)
			}
			return fmt.Sprintf("can't edit operator %s or sign accounts - recover with nsc reissue operator", name)
		}
		return fmt.Sprintf("can't sign accounts with this operator %s signing key", name)
	case "account":
		switch ref.Role {
		case roleIdentity:
			if strict || signers > 0 {
				return fmt.Sprintf("can't edit account %s; users can still be signed by its signing keys - recover with nsc reissue account", name)
			}
			return fmt.Sprintf("can't edit account %s or sign its users - recover with nsc reissue account", name)
		case roleXKey:
			return fmt.Sprintf("can't decrypt auth callout requests for account %s", name)
		default:
			return fmt.Sprintf("can't sign users or activations of account %s with this key", name)
		}
	default:
		return fmt.Sprintf("can't issue new creds for user %s; existing creds still work", name)
	}
}

// writeWorldFile writes atomically: a temp file in the same directory created
// 0600, synced and renamed into place. A symlink target is refused. A file
// without seeds is still 0600: the structure of the store is sensitive too.
func writeWorldFile(fp string, f *worldFile) error {
	d, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	d = append(d, '\n')
	if err := refuseSymlink(fp); err != nil {
		return err
	}
	dir := filepath.Dir(fp)
	if err := MaybeMakeDir(dir); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(fp)+".*")
	if err != nil {
		return err
	}
	tn := tmp.Name()
	defer os.Remove(tn)
	// the explicit close below reports its error; this one is then a no-op
	defer tmp.Close()
	if err := tmp.Chmod(0600); err != nil {
		return err
	}
	if _, err := tmp.Write(d); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tn, fp)
}

func refuseSymlink(fp string) error {
	if info, err := os.Lstat(fp); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%#q is a symlink - refusing to write", fp)
	}
	return nil
}

// readWorldFile reads and checks the header of a world file
func readWorldFile(fp string) (*worldFile, error) {
	d, err := os.ReadFile(fp)
	if err != nil {
		return nil, err
	}
	var f worldFile
	if err := json.Unmarshal(d, &f); err != nil {
		return nil, fmt.Errorf("%#q is not an nsc backup: %w", fp, err)
	}
	if !strings.HasPrefix(f.Type, worldTypePrefix) {
		return nil, fmt.Errorf("%#q is not an nsc backup", fp)
	}
	if f.Type != worldType {
		return nil, fmt.Errorf("%#q has unsupported type %q (this nsc supports %q)", fp, f.Type, worldType)
	}
	if !slices.Contains(f.Contains, sectionStore) {
		return nil, fmt.Errorf("%#q doesn't contain the store, which this nsc requires", fp)
	}
	for _, c := range f.Contains {
		switch c {
		case sectionStore:
			if f.Store == nil {
				return nil, fmt.Errorf("%#q says it contains the store but has none", fp)
			}
		case sectionKeys:
			if f.Keys == nil {
				return nil, fmt.Errorf("%#q says it contains keys but has none", fp)
			}
		default:
			return nil, fmt.Errorf("%#q contains %q, which this nsc doesn't support", fp, c)
		}
	}
	if f.Keys != nil && !slices.Contains(f.Contains, sectionKeys) {
		return nil, fmt.Errorf("%#q has keys but doesn't say it contains them", fp)
	}
	if f.Keys != nil && f.Keys.Encryption != encryptionNone {
		return nil, fmt.Errorf("%#q uses encryption %q, which this nsc doesn't support", fp, f.Keys.Encryption)
	}
	return &f, nil
}

// checkDuplicates refuses duplicate key ids, operators, accounts and user names
func checkDuplicates(st *worldStore, keys *worldKeys) error {
	seen := map[string]bool{}
	dup := func(kind, v string) error {
		k := kind + "\x00" + v
		if seen[k] {
			return fmt.Errorf("duplicate %s %q in backup", kind, v)
		}
		seen[k] = true
		return nil
	}
	if st != nil {
		for _, o := range st.Operators {
			if err := dup("operator", o.Name); err != nil {
				return err
			}
			if err := dup("operator id", o.ID); err != nil {
				return err
			}
			if err := dup("operator dir", operatorDir(o)); err != nil {
				return err
			}
			for _, a := range o.Accounts {
				if err := dup("account", o.Name+"/"+a.Name); err != nil {
					return err
				}
				if err := dup("account id", o.ID+"/"+a.ID); err != nil {
					return err
				}
				for _, u := range a.Users {
					if err := dup("user", o.Name+"/"+a.Name+"/"+u.Name); err != nil {
						return err
					}
				}
			}
		}
	}
	if keys != nil {
		for _, k := range keys.all() {
			if err := dup("key", k.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// countUsers is the number of users across an operator's accounts
func countUsers(o worldOperator) int {
	n := 0
	for _, a := range o.Accounts {
		n += len(a.Users)
	}
	return n
}

// validName is a name that is safe as one path element, by the same rule the
// store uses for every entity name
func validName(n string) bool {
	return store.ValidName(n) == nil
}

// badKeyFile is a keystore file that can't be used: it can't be read, or it
// doesn't hold the seed of the key it is named for
type badKeyFile struct {
	path   string
	reason string
}

// worldChecks collects every problem before anything is written. Fatal
// problems always refuse; inconsistencies refuse unless allowed; warnings are
// only reported.
type worldChecks struct {
	fatal    []string
	badFiles []badKeyFile
	// store files that aren't where or what nsc writes
	layout   []badKeyFile
	issues   []worldIssue
	warnings []string
}

func (c *worldChecks) fatalf(format string, args ...any) {
	c.fatal = append(c.fatal, fmt.Sprintf(format, args...))
}

func (c *worldChecks) inconsistent(kind, entity, format string, args ...any) {
	c.issues = append(c.issues, worldIssue{Kind: kind, Entity: entity, Detail: fmt.Sprintf(format, args...)})
}

func (c *worldChecks) warnf(format string, args ...any) {
	c.warnings = append(c.warnings, fmt.Sprintf(format, args...))
}

// keyFile reads the keystore file for id. It returns a nil pair when there is
// no file. The keystore refuses a file that can't be read or doesn't hold the
// seed of the key it is named for; that is recorded as bad and returns false.
func (c *worldChecks) keyFile(ks store.KeyStore, id string) (nkeys.KeyPair, bool) {
	kp, err := ks.GetKeyPair(id)
	if err != nil {
		c.badFiles = append(c.badFiles, badKeyFile{store.GetKeyPath(id), fmt.Sprintf("can't be used: %v", err)})
		return nil, false
	}
	return kp, true
}

// err is the refusal for what was found, or nil when the work can go ahead
func (c *worldChecks) err(allowInconsistent bool) error {
	var b strings.Builder
	if len(c.fatal) > 0 {
		b.WriteString(strings.Join(c.fatal, "\n"))
	}
	if len(c.badFiles) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		dir := filepath.Join(filepath.Dir(store.GetKeysDir()), "nsc-bad-keys-"+time.Now().Format("20060102-150405"))
		fmt.Fprintf(&b, "the keystore has %d bad key file(s):\n", len(c.badFiles))
		for _, f := range c.badFiles {
			fmt.Fprintf(&b, "  %s  %s\n", AbbrevHomePaths(f.path), f.reason)
		}
		b.WriteString("back them up and remove them from the keystore, then run again:\n")
		// each file keeps its path under the keystore, so files with the same
		// name in different directories don't overwrite each other
		for i, f := range c.badFiles {
			to := filepath.Base(f.path)
			if rel, err := filepath.Rel(store.GetKeysDir(), f.path); err == nil && !strings.HasPrefix(rel, "..") {
				to = rel
			}
			to = filepath.Join(dir, to)
			if i > 0 {
				b.WriteString("\n")
			}
			fmt.Fprintf(&b, "  mkdir -p %s\n  mv %s %s", shellQuote(filepath.Dir(to)), shellQuote(f.path), shellQuote(to))
		}
	}
	if len(c.layout) > 0 {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "the store has %d file(s) that don't match the store layout:\n", len(c.layout))
		for _, f := range c.layout {
			fmt.Fprintf(&b, "  %s  %s\n", AbbrevHomePaths(f.path), f.reason)
		}
		b.WriteString("inspect them with `nsc describe jwt -f <file>`, then rename, re-issue or\nremove them, and run the backup again.")
	}
	// every problem found is listed, so one run shows all there is to fix
	refused := b.Len() > 0
	if len(c.issues) > 0 && (refused || !allowInconsistent) {
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "found %d inconsistenc(ies):", len(c.issues))
		for _, i := range c.issues {
			fmt.Fprintf(&b, "\n  %s", i)
		}
		if !allowInconsistent {
			b.WriteString("\nuse --allow-inconsistent to go ahead anyway")
		}
	}
	if b.Len() > 0 {
		return errors.New(b.String())
	}
	return nil
}

// report adds the warnings, and the inconsistencies that were allowed
func (c *worldChecks) report(r *store.Report) {
	for _, i := range c.issues {
		r.AddWarning("inconsistent: %s", i)
	}
	for _, w := range c.warnings {
		r.AddWarning("%s", w)
	}
}

func (i worldIssue) String() string {
	return fmt.Sprintf("%s %s: %s", i.Entity, i.Kind, i.Detail)
}
