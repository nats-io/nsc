// Copyright 2018-2023 The NATS Authors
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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

const Version = "1"
const NSCFile = ".nsc"

const Users = "users"
const Accounts = "accounts"

var standardDirs = []string{Accounts}

var ErrNotExist = errors.New("resource does not exist")

const NoStoreSetError = "no store set"

var ErrNoStoreSet = errors.New(NoStoreSetError)

const Empty = ""

// Store is a directory that contains nsc assets
type Store struct {
	sync.Mutex
	Dir            string
	Info           Info
	DefaultAccount string
}

type Info struct {
	Managed bool   `json:"managed"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Version string `json:"version"`
}

func underlyingError(err error) error {
	switch err := err.(type) {
	case *ResourceErr:
		return err.Err
	}
	return err
}

type ResourceErr struct {
	Kind     string
	Resource string
	Err      error
}

func NewResourceNotExistErr(kind string, name string) error {
	return &ResourceErr{Kind: kind, Resource: name, Err: ErrNotExist}
}

func NewAccountNotExistErr(name string) error {
	return NewResourceNotExistErr("account", name)
}

func NewUserNotExistErr(name string) error {
	return NewResourceNotExistErr("user", name)
}

func NewOperatorNotExistErr(name string) error {
	return NewResourceNotExistErr("operator", name)
}

func (e *ResourceErr) Error() string {
	extra := ""
	switch e.Kind {
	case "account":
		extra = " in the current operator"
	case "user":
		extra = " in the current account"
	}
	return fmt.Sprintf("%s %s does not exist%s", e.Kind, e.Resource, extra)
}

func IsNotExist(err error) bool {
	return underlyingError(err) == ErrNotExist
}

func (i *Info) String() string {
	d, err := json.Marshal(i)
	if err != nil {
		return fmt.Sprintf("error serializing store type: %v", err)
	}
	return string(d)
}

func SafeName(n string) string {
	n = strings.TrimSpace(n)
	return n
}

// CreateStore creates a new Store in the specified directory.
// CreateStore will create the necessary directories and store the public key.
func CreateStore(env string, operatorsDir string, operator *NamedKey) (*Store, error) {
	var err error

	root := filepath.Join(operatorsDir, operator.Name)
	s := &Store{
		Dir: root,
		Info: Info{
			Name:    operator.Name,
			Version: Version,
			Kind:    jwt.OperatorClaim,
		},
	}

	if _, err := os.Stat(root); os.IsNotExist(err) {
		if err := os.MkdirAll(root, 0700); err != nil {
			return nil, err
		}
	}

	dirEntries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}

	if len(dirEntries) != 0 {
		return nil, fmt.Errorf("operator %q already exists in %#q", operator.Name, operatorsDir)
	}

	if operator.KP != nil {
		token, err := s.createOperatorToken(operator)
		if err != nil {
			return nil, err
		}
		// this is a local operator - so just write it
		if err := s.StoreRaw([]byte(token)); err != nil {
			return nil, fmt.Errorf("error writing operator jwt: %v", err)
		}
	} else {
		s.Info.Managed = true
	}

	d, err := json.Marshal(s.Info)
	if err != nil {
		return nil, fmt.Errorf("error serializing .nsc: %v", err)
	}
	if err := s.Write(d, NSCFile); err != nil {
		return nil, fmt.Errorf("error writing .nsc in %#q: %v", s.Dir, err)
	}

	for _, d := range standardDirs {
		dp := s.Resolve(d, Empty)
		if err = os.MkdirAll(dp, 0700); err != nil {
			return nil, fmt.Errorf("error creating %#q: %v", dp, err)
		}
	}

	return s, nil
}

func (s *Store) createOperatorToken(operator *NamedKey) (string, error) {
	pub, err := operator.KP.PublicKey()
	if err != nil {
		return "", fmt.Errorf("error reading public key: %v", err)
	}

	var v = jwt.NewOperatorClaims(string(pub))
	s.Info.Kind = jwt.OperatorClaim
	v.Name = operator.Name

	if !nkeys.IsValidPublicOperatorKey(pub) {
		return "", fmt.Errorf("unsupported key type %q - stores require operator nkeys", pub)
	}

	token, err := v.Encode(operator.KP)
	if err != nil {
		return "", err
	}

	return token, nil
}

// LoadStore loads a store from the specified directory path.
func LoadStore(dir string) (*Store, error) {
	sf := filepath.Join(dir, NSCFile)
	if _, err := os.Stat(sf); os.IsNotExist(err) {
		return nil, fmt.Errorf("%#q is not a valid data directory: %w", dir, err)
	}

	s := &Store{Dir: dir}
	if err := s.loadJson(&s.Info, ".nsc"); err != nil {
		return nil, fmt.Errorf("error loading '.nsc' file: %w", err)
	}

	return s, nil
}

func (s *Store) IsManaged() bool {
	if s == nil {
		return false
	}
	return s.Info.Managed
}

func (s *Store) Resolve(name ...string) string {
	if s == nil {
		return Empty
	}
	return filepath.Join(s.Dir, filepath.Join(name...))
}

// Has returns true if the specified asset exists
func (s *Store) Has(name ...string) bool {
	fp := s.Resolve(name...)
	return s.has(fp)
}

func (s *Store) HasAccount(name string) bool {
	return s.Has(Accounts, name, JwtName(name))
}

func (s *Store) has(fp string) bool {
	if _, err := os.Stat(fp); os.IsNotExist(err) {
		return false
	}
	return true
}

// Read reads the specified file name or subpath from the store
func (s *Store) Read(name ...string) ([]byte, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	s.Lock()
	defer s.Unlock()
	fp := s.Resolve(name...)
	d, err := os.ReadFile(fp)
	if err != nil {
		return nil, fmt.Errorf("error reading %#q: %w", fp, err)
	}
	return d, nil
}

// Write writes the specified file name or subpath in the store
func (s *Store) Write(data []byte, name ...string) error {
	if s == nil {
		return ErrNoStoreSet
	}
	s.Lock()
	defer s.Unlock()

	fp := s.Resolve(name...)
	dp := filepath.Dir(fp)

	if err := os.MkdirAll(dp, 0700); err != nil {
		return err
	}
	return os.WriteFile(fp, data, 0600)
}

func (s *Store) List(path ...string) ([]fs.DirEntry, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	s.Lock()
	defer s.Unlock()

	fp := s.Resolve(path...)
	return os.ReadDir(fp)
}

// Delete the specified file name or subpath from the store
func (s *Store) Delete(name ...string) error {
	if s == nil {
		return ErrNoStoreSet
	}
	s.Lock()
	defer s.Unlock()
	fp := s.Resolve(name...)
	return os.Remove(fp)
}

func (s *Store) ListSubContainers(name ...string) ([]string, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	var containers []string
	fp := filepath.Join(name...)
	if s.Has(fp) {
		dirEntries, err := s.List(fp)
		if err != nil {
			return nil, err
		}
		for _, i := range dirEntries {
			if i.IsDir() {
				if s.Has(fp, i.Name(), JwtName(i.Name())) {
					containers = append(containers, i.Name())
				}
			}
		}
	}
	return containers, nil
}

func (s *Store) ListEntries(name ...string) ([]string, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	var entries []string
	fp := filepath.Join(name...)
	if s.Has(fp) {
		dirEntries, err := s.List(fp)
		if err != nil {
			return nil, err
		}
		for _, v := range dirEntries {
			if !v.IsDir() && IsJwtName(v.Name()) {
				entries = append(entries, PlainName(v.Name()))
			}
		}
	}
	return entries, nil
}

func resolvePredecessorKey(ac *jwt.AccountClaims, issuerID string) (string, bool) {
	if ac == nil || issuerID == "" {
		return "", false
	}
	for _, p := range ac.Predecessors {
		if p.Account != issuerID {
			continue
		}
		if nkeys.Algorithm(p.Account) == nkeys.AlgEd25519 {
			return p.Account, true
		}
		if p.Token != "" {
			if sc, err := jwt.DecodeSuccessionClaims(p.Token); err == nil && sc.Issuer == p.Account && sc.PublicKey != "" {
				return sc.PublicKey, true
			}
		}
	}
	return "", false
}

func (s *Store) resolveKeyFromAccount(accountName, issuerID string) (string, bool) {
	if s == nil || accountName == "" || issuerID == "" {
		return "", false
	}
	ac, err := s.ReadAccountClaim(accountName)
	if err != nil || ac == nil {
		return "", false
	}
	if pub, ok := ac.ResolveKey(issuerID); ok {
		return pub, true
	}
	return resolvePredecessorKey(ac, issuerID)
}

func (s *Store) resolveKeyFromAccounts(issuerID, accountHint string) (string, bool) {
	if s == nil || issuerID == "" {
		return "", false
	}
	if accountHint != "" {
		if pub, ok := s.resolveKeyFromAccount(accountHint, issuerID); ok {
			return pub, true
		}
	}
	accounts, err := s.ListSubContainers(Accounts)
	if err != nil {
		return "", false
	}
	for _, name := range accounts {
		if name == accountHint {
			continue
		}
		if pub, ok := s.resolveKeyFromAccount(name, issuerID); ok {
			return pub, true
		}
	}
	return "", false
}

// ResolveIssuerKey resolves a canonical issuer ID to its full encoded NKey public key
// using the store's operator claim, account claims (including signing keys and predecessors),
// and local keystore as a final fallback.
func (s *Store) ResolveIssuerKey(issuerID string, accountHint string) (string, bool) {
	if s == nil || issuerID == "" {
		return "", false
	}
	if nkeys.IsValidPublicKey(issuerID) {
		return issuerID, true
	}
	if nkeys.IsValidOperatorID(issuerID) {
		if oc, err := s.ReadOperatorClaim(); err == nil && oc != nil {
			if pub, ok := oc.ResolveKey(issuerID); ok {
				return pub, true
			}
		}
	} else if nkeys.IsValidAccountID(issuerID) {
		if pub, ok := s.resolveKeyFromAccounts(issuerID, accountHint); ok {
			return pub, true
		}
	}
	ks := NewKeyStore(s.GetName())
	if pub, err := ks.GetPublicKey(issuerID); err == nil && pub != "" {
		return pub, true
	}
	return "", false
}

// DecodeClaim decodes and verifies a JWT using self-verification where possible and
// resolving post-quantum issuer public keys from the store when required.
func (s *Store) DecodeClaim(token string, accountHint string) (jwt.Claims, error) {
	token = strings.TrimSpace(token)
	ut, err := jwt.ParseUnverified(token)
	if err != nil {
		return nil, err
	}
	claims, err := ut.Verify(nil)
	if err == nil {
		return claims, nil
	}
	if !errors.Is(err, jwt.ErrIssuerKeyRequired) {
		return nil, err
	}
	issuer := ut.Issuer()
	var (
		pub string
		ok  bool
	)
	if s != nil {
		switch ut.Type() {
		case jwt.OperatorClaim:
			// Self-signed operator claims already verified above; check operator's own
			// signing keys or local keystore for operator claims signed by a signing key.
			if oc, isOp := ut.UnverifiedClaims().(*jwt.OperatorClaims); isOp {
				pub, ok = oc.ResolveKey(issuer)
			}
			if !ok {
				ks := NewKeyStore(s.GetName())
				if pk, kerr := ks.GetPublicKey(issuer); kerr == nil && pk != "" {
					pub, ok = pk, true
				}
			}
		case jwt.AccountClaim:
			if oc, oerr := s.ReadOperatorClaim(); oerr == nil && oc != nil {
				pub, ok = oc.ResolveKey(issuer)
			}
			if !ok {
				if ac, isAcc := ut.UnverifiedClaims().(*jwt.AccountClaims); isAcc {
					pub, ok = ac.ResolveKey(issuer)
				}
			}
			if !ok {
				ks := NewKeyStore(s.GetName())
				if pk, kerr := ks.GetPublicKey(issuer); kerr == nil && pk != "" {
					pub, ok = pk, true
				}
			}
		default:
			pub, ok = s.ResolveIssuerKey(issuer, accountHint)
		}
	}
	if !ok || pub == "" {
		return nil, err
	}
	return ut.VerifyWithKey(pub)
}

// DecodeGeneric decodes and verifies a JWT as GenericClaims using the store's key chain.
func (s *Store) DecodeGeneric(token string, accountHint string) (*jwt.GenericClaims, error) {
	token = strings.TrimSpace(token)
	if _, err := s.DecodeClaim(token, accountHint); err != nil {
		return nil, err
	}
	ut, err := jwt.ParseGenericUnverified(token)
	if err != nil {
		return nil, err
	}
	gc, ok := ut.UnverifiedClaims().(*jwt.GenericClaims)
	if !ok {
		return nil, errors.New("not generic claim")
	}
	return gc, nil
}

// DecodeOperatorClaims decodes and verifies an Operator JWT using the store's key chain.
func (s *Store) DecodeOperatorClaims(token string) (*jwt.OperatorClaims, error) {
	claims, err := s.DecodeClaim(token, "")
	if err != nil {
		return nil, err
	}
	oc, ok := claims.(*jwt.OperatorClaims)
	if !ok {
		return nil, errors.New("not operator claim")
	}
	return oc, nil
}

// DecodeAccountClaims decodes and verifies an Account JWT using the store's key chain.
func (s *Store) DecodeAccountClaims(token string) (*jwt.AccountClaims, error) {
	claims, err := s.DecodeClaim(token, "")
	if err != nil {
		return nil, err
	}
	ac, ok := claims.(*jwt.AccountClaims)
	if !ok {
		return nil, errors.New("not account claim")
	}
	return ac, nil
}

// DecodeUserClaims decodes and verifies a User JWT using the store's key chain.
func (s *Store) DecodeUserClaims(token string, accountHint string) (*jwt.UserClaims, error) {
	claims, err := s.DecodeClaim(token, accountHint)
	if err != nil {
		return nil, err
	}
	uc, ok := claims.(*jwt.UserClaims)
	if !ok {
		return nil, errors.New("not user claim")
	}
	return uc, nil
}

// DecodeActivationClaims decodes and verifies an Activation JWT using the store's key chain.
func (s *Store) DecodeActivationClaims(token string, accountHint string) (*jwt.ActivationClaims, error) {
	claims, err := s.DecodeClaim(token, accountHint)
	if err != nil {
		return nil, err
	}
	ac, ok := claims.(*jwt.ActivationClaims)
	if !ok {
		return nil, errors.New("not activation claim")
	}
	return ac, nil
}

func (s *Store) ClaimType(data []byte) (jwt.ClaimType, error) {
	// Decode the jwt to figure out where it goes
	token := strings.TrimSpace(string(data))
	gc, err := s.DecodeGeneric(token, "")
	if err != nil {
		if errors.Is(err, jwt.ErrIssuerKeyRequired) {
			if ut, perr := jwt.ParseUnverified(token); perr == nil {
				if uc, ok := ut.UnverifiedClaims().(*jwt.UserClaims); ok {
					issuer := uc.Issuer
					if uc.IssuerAccount != "" {
						issuer = uc.IssuerAccount
					}
					return "", fmt.Errorf("account with public key %q is not in the store", issuer)
				}
			}
		}
		return "", fmt.Errorf("invalid jwt: %w", err)
	}
	if gc.Name == "" {
		return "", errors.New("jwt claim doesn't have a name")
	}
	return gc.ClaimType(), nil
}

func PullAccount(u string) (Status, error) {
	c := &http.Client{Timeout: time.Second * 5}
	r, err := c.Get(u)
	if err != nil {
		return nil, fmt.Errorf("error pulling %q: %w", u, err)
	}
	if r.StatusCode > 299 {
		return nil, fmt.Errorf("error pulling %q: %d", u, r.StatusCode)
	}
	defer r.Body.Close()
	var buf bytes.Buffer
	_, err = io.Copy(&buf, r.Body)
	if err != nil {
		return nil, fmt.Errorf("error reading response from %q: %w", u, err)
	}
	return PullReport(r.StatusCode, buf.Bytes()), nil
}

func PushAccount(u string, data []byte) (Status, error) {
	resp, err := http.Post(u, "application/jwt", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	message, err := io.ReadAll(resp.Body)
	return PushReport(resp.StatusCode, message), err
}

func IsNatsUrl(url string) bool {
	url = strings.ToLower(strings.TrimSpace(url))
	return strings.HasPrefix(url, "nats://") || strings.HasPrefix(url, ",nats://")
}

func IsAccountServerURL(u string) bool {
	u = strings.ToLower(u)
	return strings.HasPrefix(u, "http://") || strings.HasPrefix(u, "https://")
}

func IsResolverURL(u string) bool {
	u = strings.ToLower(u)
	return strings.HasPrefix(u, "nats://") ||
		strings.HasPrefix(u, "tls://") ||
		strings.HasPrefix(u, "ws://") ||
		strings.HasPrefix(u, "wss://")
}

func (s *Store) handleManagedAccount(data []byte) (*Report, error) {
	ac, err := s.DecodeAccountClaims(string(data))
	if err != nil {
		return nil, fmt.Errorf("error decoding account claim")
	}

	oc, err := s.ReadOperatorClaim()
	if err != nil {
		return nil, fmt.Errorf("unable to push to the operator - failed to read operator claim: %w", err)
	}
	r := NewDetailedReport(false)
	if oc.AccountServerURL == "" || IsResolverURL(oc.AccountServerURL) {
		r.Label = "stored self signed account jwt"
		r.AddWarning("unable to push to %q - operator doesn't set an account server url or manual exchange necessary", oc.Name)
		return r, nil
	}

	u, err := url.Parse(oc.AccountServerURL)
	if err != nil {
		return nil, fmt.Errorf("unable to push to the %q - failed to parse account server url (%q): %w", oc.Name, oc.AccountServerURL, err)
	}

	r.Label = "synchronized account jwt with account server"
	// this is an url - join with path
	u.Path = path.Join(u.Path, "accounts", ac.Subject)
	push, err := PushAccount(u.String(), data)
	if err != nil {
		r.AddError("error pushing account %q: %v", ac.Name, err)
		return r, nil
	}
	r.Add(push)
	if push.Code() == OK {
		pull, err := PullAccount(u.String())
		if err != nil {
			r.AddError("error pulling account %q: %v", ac.Name, err)
		}
		r.Add(pull)
	}
	return r, nil
}

func (s *Store) StoreClaim(data []byte) (*Report, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	ct, err := s.ClaimType(data)
	if err != nil {
		return nil, err
	}
	if ct == jwt.AccountClaim && s.IsManaged() {
		var pull Report
		pp, err := s.handleManagedAccount(data)
		if pp != nil {
			if len(pp.Details) >= 2 {
				pull = *pp.Details[1].(*Report)
			}
		}
		if err != nil {
			return pp, err
		}

		if pull.Code() == OK {
			// the pull succeeded so we have a JWT
			if err := s.StoreRaw(pull.Data); err != nil {
				pp.AddError("failed to store jwt: %v", err)
				return pp, err
			}
		} else {
			// Push OK but failed pull, store self-signed
			if err := s.StoreRaw(data); err != nil {
				pp.AddError("failed to store self-signed jwt: %v", err)
				return pp, err
			}
			pp.AddWarning("perform push/pull again or exchange self-signed JWT manually")
		}
		return pp, nil
	} else {
		return nil, s.StoreRaw(data)
	}
}

func (s *Store) StoreRaw(data []byte) error {
	if s == nil {
		return ErrNoStoreSet
	}
	token := strings.TrimSpace(string(data))
	claims, err := s.DecodeClaim(token, "")
	if err != nil {
		if errors.Is(err, jwt.ErrIssuerKeyRequired) {
			if ut, perr := jwt.ParseUnverified(token); perr == nil {
				if uc, ok := ut.UnverifiedClaims().(*jwt.UserClaims); ok {
					issuer := uc.Issuer
					if uc.IssuerAccount != "" {
						issuer = uc.IssuerAccount
					}
					return fmt.Errorf("account with public key %q is not in the store", issuer)
				}
			}
		}
		return fmt.Errorf("invalid jwt: %w", err)
	}
	claimName := SafeName(claims.Claims().Name)
	if claimName == "" {
		return errors.New("jwt claim doesn't have a name")
	}
	if claimName == "." || claimName == ".." || strings.ContainsAny(claimName, `/\`) || filepath.Base(claimName) != claimName {
		return fmt.Errorf("invalid jwt claim name %q", claimName)
	}
	var path string
	switch c := claims.(type) {
	case *jwt.AccountClaims:
		path = filepath.Join(Accounts, claimName, JwtName(claimName))
	case *jwt.UserClaims:
		issuer := c.Issuer
		if c.IssuerAccount != "" {
			issuer = c.IssuerAccount
		}
		var account string
		dirEntries, err := s.List(Accounts)
		if err != nil {
			return err
		}
		for _, i := range dirEntries {
			if i.IsDir() {
				ac, err := s.ReadAccountClaim(i.Name())
				if err != nil {
					return err
				}
				if ac.DidSign(c) {
					account = i.Name()
					break
				}
			}
		}
		if account == "" {
			return fmt.Errorf("account with public key %q is not in the store", issuer)
		}
		path = filepath.Join(Accounts, account, Users, JwtName(claimName))
	case *jwt.OperatorClaims:
		path = JwtName(s.GetName())
	default:
		return fmt.Errorf("unsuported store claim type: %s", claims.ClaimType())
	}

	return s.Write(data, path)
}

func (s *Store) GetName() string {
	if s == nil {
		return Empty
	}
	return s.Info.Name
}

func JwtName(name string) string {
	return fmt.Sprintf("%s.jwt", SafeName(name))
}

func IsJwtName(name string) bool {
	return strings.HasSuffix(name, ".jwt")
}

func PlainName(name string) string {
	if strings.HasSuffix(name, ".jwt") {
		return name[:len(name)-4]
	}
	return name
}

func (s *Store) loadJson(v interface{}, name ...string) error {
	if s == nil {
		return ErrNoStoreSet
	}
	if s.Has(name...) {
		d, err := s.Read(name...)
		if err != nil {
			return err
		}
		err = json.Unmarshal(d, &v)
		if err != nil {
			return err
		}
		return nil
	}
	return nil
}

func (s *Store) LoadClaim(name ...string) (*jwt.GenericClaims, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	if s.Has(name...) {
		d, err := s.Read(name...)
		if err != nil {
			return nil, err
		}
		var accountHint string
		if len(name) >= 2 && name[0] == Accounts {
			accountHint = name[1]
		}
		c, err := s.DecodeGeneric(string(d), accountHint)
		if err != nil {
			return nil, err
		}
		return c, nil
	}
	return nil, nil
}

func (s *Store) ReadOperatorClaim() (*jwt.OperatorClaims, error) {
	d, err := s.ReadRawOperatorClaim()
	if err != nil {
		return nil, err
	}
	c, err := s.DecodeOperatorClaims(string(d))
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) ReadRawOperatorClaim() ([]byte, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	fn := JwtName(s.GetName())
	if s.Has(fn) {
		d, err := s.Read(fn)
		if err != nil {
			return nil, err
		}
		return d, nil
	}
	return nil, NewOperatorNotExistErr(s.GetName())
}

func (s *Store) ReadAccountClaim(name string) (*jwt.AccountClaims, error) {
	d, err := s.ReadRawAccountClaim(name)
	if err != nil {
		return nil, err
	}
	c, err := s.DecodeAccountClaims(string(d))
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) ReadRawAccountClaim(name string) ([]byte, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	if s.Has(Accounts, name, JwtName(name)) {
		d, err := s.Read(Accounts, name, JwtName(name))
		if err != nil {
			return nil, err
		}
		return d, nil
	}
	return nil, NewAccountNotExistErr(name)
}

func (s *Store) ReadUserClaim(accountName string, name string) (*jwt.UserClaims, error) {
	d, err := s.ReadRawUserClaim(accountName, name)
	if err != nil {
		return nil, err
	}
	c, err := s.DecodeUserClaims(string(d), accountName)
	if err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) ReadRawUserClaim(accountName string, name string) ([]byte, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	if s.Has(Accounts, accountName, Users, JwtName(name)) {
		d, err := s.Read(Accounts, accountName, Users, JwtName(name))
		if err != nil {
			return nil, err
		}
		return d, nil
	}
	return nil, NewUserNotExistErr(name)
}

func (s *Store) LoadRootClaim() (*jwt.GenericClaims, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	fn := JwtName(s.GetName())
	if s.Has(fn) {
		return s.LoadClaim(fn)
	}
	return nil, nil
}

func (s *Store) LoadDefaultEntity(kind string) (*jwt.GenericClaims, error) {
	if s == nil {
		return nil, ErrNoStoreSet
	}
	dirs, err := s.ListSubContainers(kind)
	if err != nil {
		return nil, fmt.Errorf("error listing %s: %w", kind, err)
	}
	if len(dirs) == 1 {
		ac, err := s.LoadClaim(kind, dirs[0], JwtName(dirs[0]))
		if err != nil {
			return nil, fmt.Errorf("error reading %s %#q: %w", kind, dirs[0], err)
		}
		return ac, nil
	}

	pwd, err := os.Getwd()
	if err != nil {
		return nil, fmt.Errorf("unable to get pwd: %v", err)
	}

	for _, n := range dirs {
		tp := filepath.Join(s.Dir, kind, n)
		if strings.HasPrefix(pwd, tp) {
			if s.Has(kind, filepath.Base(pwd), JwtName(filepath.Base(pwd))) {
				ac, err := s.LoadClaim(kind, filepath.Base(pwd), JwtName(filepath.Base(pwd)))
				if err != nil {
					return nil, fmt.Errorf("error reading %s %#q: %w", kind, dirs[0], err)
				}
				return ac, nil
			} else {
				continue
			}
		}
	}
	return nil, nil
}

func (s *Store) GetRootPublicKey() (string, error) {
	if s == nil {
		return "", ErrNoStoreSet
	}
	c, err := s.LoadRootClaim()
	if err != nil {
		return "", err
	}
	if c != nil {
		return c.Subject, nil
	}
	return "", nil
}

type Entity struct {
	Name      string
	PublicKey string
}

type Context struct {
	Operator Entity
	Account  Entity
	KeyStore KeyStore
	Store    *Store
}

func (ctx *Context) SetContext(name string, pub string) error {
	pre, err := PubKeyType(pub)
	if err != nil {
		return fmt.Errorf("error parsing public key: %w", err)
	}

	var e *Entity
	switch pre {
	case nkeys.PrefixByteOperator:
		e = &ctx.Operator
	case nkeys.PrefixByteAccount:
		e = &ctx.Account
	}

	if e != nil {
		e.Name = name
		e.PublicKey = CanonicalKeyID(pub)
	}

	return nil
}

func (s *Store) loadClaimUnverified(name ...string) (*jwt.GenericClaims, error) {
	d, err := s.Read(name...)
	if err != nil {
		return nil, err
	}
	ut, err := jwt.ParseGenericUnverified(strings.TrimSpace(string(d)))
	if err != nil {
		return nil, err
	}
	gc, ok := ut.UnverifiedClaims().(*jwt.GenericClaims)
	if !ok {
		return nil, errors.New("not generic claim")
	}
	return gc, nil
}

func (s *Store) GetContext() (*Context, error) {
	var c Context
	var err error

	c.Store = s
	c.KeyStore = NewKeyStore(s.Info.Name)

	root, err := s.LoadRootClaim()
	if err != nil {
		if errors.Is(err, jwt.ErrIssuerKeyRequired) {
			root, err = s.loadClaimUnverified(JwtName(s.GetName()))
		}
		if err != nil {
			return nil, fmt.Errorf("error reading root: %w", err)
		}
	}

	if root != nil {
		if err = c.SetContext(root.Name, root.Subject); err != nil {
			return nil, err
		}
	}

	// try to set a default account
	var ac *jwt.GenericClaims

	if s.DefaultAccount != "" {
		ac, err = s.LoadClaim(Accounts, s.DefaultAccount, JwtName(s.DefaultAccount))
		if err != nil && errors.Is(err, jwt.ErrIssuerKeyRequired) {
			ac, err = s.loadClaimUnverified(Accounts, s.DefaultAccount, JwtName(s.DefaultAccount))
		}
	} else {
		ac, err = s.LoadDefaultEntity(Accounts)
		if err != nil && errors.Is(err, jwt.ErrIssuerKeyRequired) {
			if dirs, lerr := s.ListSubContainers(Accounts); lerr == nil && len(dirs) == 1 {
				ac, err = s.loadClaimUnverified(Accounts, dirs[0], JwtName(dirs[0]))
			}
		}
	}

	if err != nil {
		return nil, err
	}
	if ac != nil {
		c.SetContext(ac.Name, ac.Subject)
	}
	return &c, nil
}

func (ctx *Context) ResolveKey(flagValue string, kinds ...nkeys.PrefixByte) (nkeys.KeyPair, error) {
	kp, err := ResolveKey(flagValue)
	if err != nil {
		return nil, err
	}
	sort.Slice(kinds, func(i, j int) bool {
		switch kind := kinds[i]; {
		case kind == nkeys.PrefixByteAccount && kinds[j] == nkeys.PrefixByteOperator:
			return false
		case kind == nkeys.PrefixByteUser && kinds[j] == nkeys.PrefixByteOperator:
			return false
		case kind == nkeys.PrefixByteUser && kinds[j] == nkeys.PrefixByteAccount:
			return false
		default:
			return true
		}
	})
	for _, kind := range kinds {
		if kp == nil {
			var pk string
			switch kind {
			case nkeys.PrefixByteAccount:
				pk = ctx.Account.PublicKey
			case nkeys.PrefixByteOperator:
				pk = ctx.Operator.PublicKey
			default:
				return nil, fmt.Errorf("unsupported key %d resolution", kind)
			}
			// don't try to resolve empty
			if pk != "" {
				kp, err = ctx.KeyStore.GetKeyPair(pk)
				if err != nil {
					continue
				}
			}
			// not found
			if kp == nil {
				continue
			}
		}
		if !KeyPairTypeOk(kind, kp) {
			err = fmt.Errorf("unexpected resolved keytype type")
			continue
		}
		if kp != nil {
			err = nil
			break
		}
	}
	return kp, err
}

// Returns an user name for the account if there's only one user
func (ctx *Context) DefaultUser(accountName string) *string {
	users, err := ctx.Store.ListEntries(Accounts, accountName, Users)
	if err != nil {
		return nil
	}
	if len(users) == 1 {
		return &users[0]
	}
	return nil
}

func (ctx *Context) DefaultUserClaim(accountName string) (*jwt.UserClaims, error) {
	n := ctx.DefaultUser(accountName)
	if n != nil {
		userClaim, err := ctx.Store.ReadUserClaim(accountName, *n)
		if err != nil {
			return nil, err
		}
		return userClaim, nil
	}
	return nil, fmt.Errorf("no default user available for account %s", accountName)
}

// GetAccountKeys returns the canonical key IDs for the named account followed
// by its signing keys
func (ctx *Context) GetAccountKeys(name string) ([]string, error) {
	var keys []string
	ac, err := ctx.Store.ReadAccountClaim(name)
	if err != nil && !IsNotExist(err) {
		return nil, err
	}
	if ac == nil {
		// not found
		return nil, nil
	}
	keys = append(keys, ac.Subject)
	for _, k := range ac.SigningKeys.Keys() {
		keys = append(keys, CanonicalKeyID(k))
	}
	return keys, nil
}

// GetOperatorKeys returns the canonical key IDs for the operator
// followed by its signing keys
func (ctx *Context) GetOperatorKeys() ([]string, error) {
	var keys []string
	oc, err := ctx.Store.ReadOperatorClaim()
	if err != nil {
		return nil, err
	}
	if oc == nil {
		// not found
		return nil, nil
	}
	keys = append(keys, oc.Subject)
	for _, k := range oc.SigningKeys {
		keys = append(keys, CanonicalKeyID(k))
	}
	return keys, nil
}
