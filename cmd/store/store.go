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
	"unicode"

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

// ValidName checks that an entity name is safe as one path element, since
// the store names files and directories after its entities: not empty, not
// "." or "..", without a path separator of either kind, and without control
// characters, which no file system takes in every position (NUL in none).
// Every name that
// becomes a path is checked with it, wherever the name comes from.
func ValidName(n string) error {
	switch {
	case n == "":
		return errors.New("name is required")
	case strings.ContainsAny(n, `/\`) || filepath.Base(n) != n:
		return errors.New("name cannot contain '/' or '\\'")
	case n == "." || n == "..":
		return fmt.Errorf("name %q is not valid", n)
	case strings.ContainsFunc(n, unicode.IsControl):
		return fmt.Errorf("name %q cannot contain control characters", n)
	}
	return nil
}

// CreateStore creates a new Store in the specified directory.
// CreateStore will create the necessary directories and store the public key.
func CreateStore(env string, operatorsDir string, operator *NamedKey) (_ *Store, err error) {
	root := filepath.Join(operatorsDir, operator.Name)
	if err := CheckOperatorDir(root); err != nil {
		return nil, err
	}
	s := &Store{
		Dir: root,
		Info: Info{
			Name:    operator.Name,
			Version: Version,
			Kind:    jwt.OperatorClaim,
		},
	}

	_, serr := os.Stat(root)
	created := os.IsNotExist(serr)
	if created {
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
	// on failure remove what was written here, so a retry finds the
	// directory empty again
	defer func() {
		if err != nil {
			removeCreated(root, created, operator.Name)
		}
	}()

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

// VerifyToken verifies a parsed JWT. A token that carries its own key verifies
// by itself. A post-quantum token needs resolve to supply the full public key
// of the issuer.
func VerifyToken(ut *jwt.UnverifiedToken, resolve jwt.KeyResolver) (jwt.Claims, error) {
	claims, err := ut.Verify(nil)
	if err == nil {
		return claims, nil
	}
	if errors.Is(err, jwt.ErrIssuerKeyRequired) {
		if pub, ok := resolve(ut.Issuer()); ok && pub != "" {
			return ut.VerifyWithKey(pub)
		}
	}
	return nil, err
}

// UnverifiedClaims parses a JWT and returns its claims as T. It does not verify
// the signature. Do not use the claims for an authorization decision.
func UnverifiedClaims[T jwt.Claims](token string) (T, bool) {
	c, _, err := ParseAs[T](token, "")
	return c, err == nil
}

// ParseAs parses a JWT from the store as T, and returns the parsed token with
// it for a later VerifyToken. It does not verify the signature: a JWT that its
// parent no longer authorizes still loads, so that it can be shown, edited and
// signed again. Validate verifies.
func ParseAs[T jwt.Claims](token, kind string) (T, *jwt.UnverifiedToken, error) {
	var zero T
	ut, err := jwt.ParseUnverified(strings.TrimSpace(token))
	if err != nil {
		return zero, nil, err
	}
	c, ok := ut.UnverifiedClaims().(T)
	if !ok {
		return zero, nil, fmt.Errorf("not %s claim", kind)
	}
	return c, ut, nil
}

// loadAs is ParseAs without the token.
func loadAs[T jwt.Claims](token, kind string) (T, error) {
	c, _, err := ParseAs[T](token, kind)
	return c, err
}

// GenericClaims parses a JWT as GenericClaims. It does not verify the signature.
func GenericClaims(token string) (*jwt.GenericClaims, error) {
	ut, err := jwt.ParseGenericUnverified(strings.TrimSpace(token))
	if err != nil {
		return nil, err
	}
	gc, ok := ut.UnverifiedClaims().(*jwt.GenericClaims)
	if !ok {
		return nil, errors.New("not generic claim")
	}
	return gc, nil
}

// IssuingAccountID is the ID of the account that issued a JWT: its
// issuer_account, or its issuer when the account identity signed it.
func IssuingAccountID(ut *jwt.UnverifiedToken) string {
	if id := ut.IssuerAccount(); id != "" {
		return id
	}
	return ut.Issuer()
}

// AccountByID returns the name and claims of the account in the store whose ID is id.
func (s *Store) AccountByID(id string) (string, *jwt.AccountClaims, bool) {
	if s == nil || id == "" {
		return "", nil, false
	}
	names, err := s.ListSubContainers(Accounts)
	if err != nil {
		return "", nil, false
	}
	for _, n := range names {
		if ac, err := s.ReadAccountClaim(n); err == nil && ac.Subject == id {
			return n, ac, true
		}
	}
	return "", nil, false
}

// issuingAccount returns the account claims of the account that issued ut.
// When accountName is set, the JWT must name that account.
func (s *Store) issuingAccount(ut *jwt.UnverifiedToken, accountName string) (*jwt.AccountClaims, error) {
	id := IssuingAccountID(ut)
	if accountName == "" {
		_, ac, ok := s.AccountByID(id)
		if !ok {
			return nil, fmt.Errorf("account with public key %q is not in the store", id)
		}
		return ac, nil
	}
	ac, err := s.ReadAccountClaim(accountName)
	if err != nil {
		return nil, err
	}
	if ac.Subject != id {
		return nil, fmt.Errorf("jwt %q is issued by account %q, not by account %q (%s)", ut.Subject(), id, accountName, ac.Subject)
	}
	return ac, nil
}

// IssuerResolver resolves the issuer key of ut the way nats-server does: from
// the keys of its parent only. An operator signs itself, the operator signs
// an account (or the account signs itself), and the account named by the JWT
// signs everything else. A key that the parent no longer lists doesn't resolve.
func (s *Store) IssuerResolver(ut *jwt.UnverifiedToken, accountName string) jwt.KeyResolver {
	r, err := s.issuerResolver(ut, accountName)
	if err != nil {
		return noKey
	}
	return r
}

// noKey is a resolver that knows no keys.
func noKey(string) (string, bool) { return "", false }

// issuerResolver is IssuerResolver, with the reason the issuing account
// can't be found.
func (s *Store) issuerResolver(ut *jwt.UnverifiedToken, accountName string) (jwt.KeyResolver, error) {
	if s == nil {
		return nil, errors.New("no store")
	}
	switch c := ut.UnverifiedClaims().(type) {
	case *jwt.OperatorClaims:
		return c.ResolveKey, nil
	case *jwt.AccountClaims:
		oc, _ := s.ReadOperatorClaim()
		return AccountJWTResolver(oc, c), nil
	default:
		ac, err := s.issuingAccount(ut, accountName)
		if err != nil {
			return nil, err
		}
		return ac.ResolveKey, nil
	}
}

// AccountJWTResolver resolves the issuer key of an account JWT: a key of the
// operator, or of the account itself when it is self-signed.
func AccountJWTResolver(oc *jwt.OperatorClaims, ac *jwt.AccountClaims) jwt.KeyResolver {
	return func(issuer string) (string, bool) {
		if oc != nil {
			if pub, ok := oc.ResolveKey(issuer); ok {
				return pub, true
			}
		}
		return ac.ResolveKey(issuer)
	}
}

// DecodeClaim decodes and verifies a JWT. A JWT that doesn't verify by itself,
// as a post-quantum one, verifies with the keys of its parent in the store, see
// IssuerResolver. accountName, when set, is the account that must have issued a
// user JWT. Use it for JWTs from outside the store. To read a JWT that is in the
// store use the Read and Load functions, which don't verify.
func (s *Store) DecodeClaim(token string, accountName string) (jwt.Claims, error) {
	ut, err := jwt.ParseUnverified(strings.TrimSpace(token))
	if err != nil {
		return nil, err
	}
	// a user that names an account must be issued by it
	if accountName != "" && ut.Type() == jwt.UserClaim && s != nil {
		r, err := s.issuerResolver(ut, accountName)
		if err != nil {
			return nil, err
		}
		return VerifyToken(ut, r)
	}
	// a JWT that verifies by itself needs nothing from the store
	c, err := ut.Verify(nil)
	if !errors.Is(err, jwt.ErrIssuerKeyRequired) {
		return c, err
	}
	r, rerr := s.issuerResolver(ut, accountName)
	if rerr != nil {
		return nil, fmt.Errorf("%w: %v", err, rerr)
	}
	return VerifyToken(ut, r)
}

// decodeAs decodes and verifies a JWT, and returns its claims as T.
func decodeAs[T jwt.Claims](s *Store, token, accountName, kind string) (T, error) {
	var zero T
	claims, err := s.DecodeClaim(token, accountName)
	if err != nil {
		return zero, err
	}
	c, ok := claims.(T)
	if !ok {
		return zero, fmt.Errorf("not %s claim", kind)
	}
	return c, nil
}

// DecodeOperatorClaims decodes and verifies an Operator JWT using the store's key chain.
func (s *Store) DecodeOperatorClaims(token string) (*jwt.OperatorClaims, error) {
	return decodeAs[*jwt.OperatorClaims](s, token, "", "operator")
}

// DecodeAccountClaims decodes and verifies an Account JWT using the store's key chain.
func (s *Store) DecodeAccountClaims(token string) (*jwt.AccountClaims, error) {
	return decodeAs[*jwt.AccountClaims](s, token, "", "account")
}

// DecodeUserClaims decodes and verifies a User JWT using the store's key chain.
func (s *Store) DecodeUserClaims(token string, accountName string) (*jwt.UserClaims, error) {
	return decodeAs[*jwt.UserClaims](s, token, accountName, "user")
}

// DecodeActivationClaims decodes and verifies an Activation JWT using the store's key chain.
func (s *Store) DecodeActivationClaims(token string, accountName string) (*jwt.ActivationClaims, error) {
	return decodeAs[*jwt.ActivationClaims](s, token, accountName, "activation")
}

func (s *Store) ClaimType(data []byte) (jwt.ClaimType, error) {
	// parse the jwt to figure out where it goes
	gc, err := GenericClaims(string(data))
	if err != nil {
		return "", fmt.Errorf("invalid jwt: %w", err)
	}
	if gc.Name == "" {
		return "", errors.New("jwt claim doesn't have a name")
	}
	return gc.ClaimType(), nil
}

const maxHTTPBodyBytes = 4 << 20

func PullAccount(u string) (Status, error) {
	c := &http.Client{Timeout: time.Second * 15}
	r, err := c.Get(u)
	if err != nil {
		return nil, fmt.Errorf("error pulling %q: %w", u, err)
	}
	defer r.Body.Close()
	if r.StatusCode > 299 {
		return nil, fmt.Errorf("error pulling %q: %d", u, r.StatusCode)
	}
	var buf bytes.Buffer
	_, err = io.Copy(&buf, io.LimitReader(r.Body, maxHTTPBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("error reading response from %q: %w", u, err)
	}
	return PullReport(r.StatusCode, buf.Bytes()), nil
}

func PushAccount(u string, data []byte) (Status, error) {
	c := &http.Client{Timeout: time.Second * 15}
	resp, err := c.Post(u, "application/jwt", bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	message, err := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBodyBytes))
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
	ac, err := loadAs[*jwt.AccountClaims](string(data), "account")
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
	if !s.IsManaged() {
		// only a managed store uses the claim type
		return nil, s.StoreRaw(data)
	}
	ct, err := s.ClaimType(data)
	if err != nil {
		return nil, err
	}
	if ct == jwt.AccountClaim {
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
			// Verify the pulled JWT belongs to the pushed account and is signed by the operator
			// before storing it locally.
			pushedAC, perr := loadAs[*jwt.AccountClaims](string(data), "account")
			if perr != nil {
				pp.AddError("failed to decode pushed account jwt: %v", perr)
				return pp, perr
			}
			pulledAC, derr := s.DecodeAccountClaims(string(pull.Data))
			if derr != nil {
				pp.AddError("failed to decode pulled account jwt: %v", derr)
				return pp, derr
			}
			if pulledAC.Subject != pushedAC.Subject {
				err := fmt.Errorf("pulled account subject %q does not match pushed account %q", pulledAC.Subject, pushedAC.Subject)
				pp.AddError("%v", err)
				return pp, err
			}
			if oc, oerr := s.ReadOperatorClaim(); oerr == nil && oc != nil && !oc.DidSign(pulledAC) {
				err := fmt.Errorf("pulled account %q is not signed by operator %q", pulledAC.Name, oc.Name)
				pp.AddError("%v", err)
				return pp, err
			}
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
	ut, err := jwt.ParseUnverified(token)
	if err != nil {
		return fmt.Errorf("invalid jwt: %w", err)
	}
	claims := ut.UnverifiedClaims()
	if claims == nil {
		return errors.New("invalid jwt")
	}
	claimName := SafeName(claims.Claims().Name)
	if claimName == "" {
		return errors.New("jwt claim doesn't have a name")
	}
	if err := ValidName(claimName); err != nil {
		return fmt.Errorf("invalid jwt claim name %q: %w", claimName, err)
	}
	var path string
	switch c := claims.(type) {
	case *jwt.AccountClaims:
		oc, _ := s.ReadOperatorClaim()
		if err := checkSignature(ut, AccountJWTResolver(oc, c)); err != nil {
			return err
		}
		path = filepath.Join(Accounts, claimName, JwtName(claimName))
	case *jwt.UserClaims:
		// a user goes in the directory of the account that it names
		id := IssuingAccountID(ut)
		account, ac, ok := s.AccountByID(id)
		if !ok {
			return fmt.Errorf("account with public key %q is not in the store", id)
		}
		if err := checkSignature(ut, ac.ResolveKey); err != nil {
			return err
		}
		if scope, ok := ac.SigningKeys.GetScope(c.Issuer); ok && scope != nil {
			if verr := scope.ValidateScopedSigner(c); verr != nil {
				return verr
			}
		}
		path = filepath.Join(Accounts, account, Users, JwtName(claimName))
	case *jwt.OperatorClaims:
		if err := checkSignature(ut, c.ResolveKey); err != nil {
			return err
		}
		path = JwtName(s.GetName())
	default:
		return fmt.Errorf("unsuported store claim type: %s", claims.ClaimType())
	}

	return s.Write(data, path)
}

// checkSignature refuses a JWT whose signature doesn't match its issuer key,
// as one that was changed after it was signed. It doesn't check that the
// issuer is a current key of its parent, so a JWT signed by a key that was
// since removed is stored; validate reports it. A post-quantum issuer whose
// key can't be found can't be checked.
func checkSignature(ut *jwt.UnverifiedToken, resolve jwt.KeyResolver) error {
	if _, err := VerifyToken(ut, resolve); err != nil && !errors.Is(err, jwt.ErrIssuerKeyRequired) {
		return fmt.Errorf("invalid jwt: %w", err)
	}
	return nil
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
		return GenericClaims(string(d))
	}
	return nil, nil
}

func (s *Store) ReadOperatorClaim() (*jwt.OperatorClaims, error) {
	d, err := s.ReadRawOperatorClaim()
	if err != nil {
		return nil, err
	}
	return loadAs[*jwt.OperatorClaims](string(d), "operator")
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
	return loadAs[*jwt.AccountClaims](string(d), "account")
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
	return loadAs[*jwt.UserClaims](string(d), "user")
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

func (s *Store) GetContext() (*Context, error) {
	var c Context
	var err error

	c.Store = s
	c.KeyStore = NewKeyStore(s.Info.Name)

	root, err := s.LoadRootClaim()
	if err != nil {
		return nil, fmt.Errorf("error reading root: %w", err)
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
	} else {
		ac, err = s.LoadDefaultEntity(Accounts)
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
				if ctx.Store != nil && ctx.Account.Name != "" {
					if ac, aerr := ctx.Store.ReadAccountClaim(ctx.Account.Name); aerr == nil && ac != nil && ac.PrincipalID() != "" {
						pk = ac.PrincipalID()
					}
				}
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

// GetAccountKeys returns the canonical key IDs for the named account's active
// principal key followed by its signing keys.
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
	seen := make(map[string]struct{}, 1+len(ac.SigningKeys))
	pid := ac.PrincipalID()
	if pid == "" {
		pid = ac.Subject
	}
	if pid != "" {
		keys = append(keys, pid)
		seen[pid] = struct{}{}
	}
	for _, k := range ac.SigningKeys.Keys() {
		id := CanonicalKeyID(k)
		if _, ok := seen[id]; !ok {
			keys = append(keys, id)
			seen[id] = struct{}{}
		}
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

// Within reports whether dir is parent or inside it. Both must be absolute.
func Within(dir string, parent string) bool {
	rel, err := filepath.Rel(parent, dir)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// removeCreated removes the files CreateStore writes, by name, and the
// operator directory if CreateStore made it. Removals don't recurse, so a
// file anyone else put there is never deleted - it just stays behind.
func removeCreated(root string, created bool, name string) {
	for _, n := range []string{JwtName(name), NSCFile} {
		_ = os.Remove(filepath.Join(root, n))
	}
	for _, d := range standardDirs {
		_ = os.Remove(filepath.Join(root, d))
	}
	if created {
		_ = os.Remove(root)
	}
}

// CheckOperatorDir refuses an operator directory that would land on the
// keystore: inside its keys/ or creds/ directory, or a directory holding the
// keystore. That can only happen when the store directory and the
// keystore overlap.
func CheckOperatorDir(dir string) error {
	d, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	k, err := filepath.Abs(GetKeysDir())
	if err != nil {
		return err
	}
	if Within(d, filepath.Join(k, KeysDir)) || Within(d, filepath.Join(k, CredsDir)) || Within(k, d) {
		return fmt.Errorf("operator directory %#q would collide with the keystore %#q - use separate directories for the store and the keystore", dir, k)
	}
	return nil
}
