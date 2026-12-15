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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

// reissueUserHint is appended to errors of a reissue without -K
const reissueUserHint = "pass -K <key> to sign the user with a current key of the account"

func createReIssueUserCmd() *cobra.Command {
	var params ReIssueUserParams
	cmd := &cobra.Command{
		Use:   "user",
		Short: "Reissue a user with a new key, keeping its name, permissions and limits",
		Long: `Gives a user a new identity key. The name, permissions, limits and tags of the
user are kept; only its key (sub) changes, and the JWT is signed again.

Without -K the user is signed by its current issuer, whose private key must be
in the keystore. With -K the user is signed by that key, which must be a current
key of the account. A scoped user can't move to an unscoped key, and a user with
permissions or limits of its own can't move to a scoped key.

The new key takes the algorithm of the signer unless --alg says otherwise. A
classical (ed25519) key can't sign a post-quantum user. A generated key is
stored in the keystore and the user's creds file is rewritten with the new JWT
and seed. A key given with --new-key is user-managed and never stored, so no
creds file is written and any old one is removed. The private key of the
outgoing user key is removed from the keystore unless a user under the store
root still uses it, or might, as some user couldn't be read.

Revocations are not changed. Creds handed out with the outgoing key stay valid
until the key is revoked with "nsc revocations add-user -a <account> -u <key>".`,
		Example: `nsc reissue user -n U
nsc reissue user -a A -n U -K <account signing key>
nsc reissue user -a A -n U --alg mldsa44
nsc reissue user -a A -n U --alg ed25519
nsc reissue user -a A -n U --new-key <seed or path to seed>`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}
	cmd.Flags().StringVarP(&params.name, "name", "n", "", "user to reissue")
	params.AccountContextParams.BindFlags(cmd)
	cmd.Flags().StringVar(&params.algStr, "alg", "", signingAlgUsage+"; defaults to the algorithm of the signer")
	cmd.Flags().StringVar(&params.newKeyPath, "new-key", "", "optional seed or path to seed for the new user key (user-managed: not stored, no creds file written)")
	return cmd
}

func init() {
	reIssue.AddCommand(createReIssueUserCmd())
}

type ReIssueUserParams struct {
	AccountContextParams
	SignerParams
	name       string
	algStr     string
	newKeyPath string

	claim       *jwt.UserClaims
	ac          *jwt.AccountClaims
	newUserKP   nkeys.KeyPair
	newKeyGen   bool
	withKey     bool
	algChange   string
	scopeChange string
}

func (p *ReIssueUserParams) SetDefaults(ctx ActionCtx) error {
	p.name = NameFlagOrArgument(p.name, ctx)
	if err := p.AccountContextParams.SetDefaults(ctx); err != nil {
		return err
	}
	p.SignerParams.SetDefaults(nkeys.PrefixByteAccount, true, ctx)
	p.withKey = keyFlagGiven(ctx)
	if p.newKeyPath != "" && p.algStr != "" {
		ctx.CurrentCmd().SilenceUsage = false
		return errors.New("--alg cannot be combined with --new-key, the key sets the algorithm")
	}
	return nil
}

func (p *ReIssueUserParams) PreInteractive(ctx ActionCtx) error {
	var err error
	if err = p.AccountContextParams.Edit(ctx); err != nil {
		return err
	}
	if p.name == "" {
		p.name, err = PickUser(ctx.StoreCtx(), p.AccountContextParams.Name)
	}
	return err
}

func (p *ReIssueUserParams) Load(ctx ActionCtx) error {
	if err := p.AccountContextParams.Validate(ctx); err != nil {
		return err
	}
	if p.name == "" {
		if n := ctx.StoreCtx().DefaultUser(p.AccountContextParams.Name); n != nil {
			p.name = *n
		}
	}
	if p.name == "" {
		ctx.CurrentCmd().SilenceUsage = false
		return errors.New("user name is required")
	}
	s := ctx.StoreCtx().Store
	if !s.Has(store.Accounts, p.AccountContextParams.Name, store.Users, store.JwtName(p.name)) {
		return fmt.Errorf("user %q not found", p.name)
	}
	var err error
	if p.claim, err = s.ReadUserClaim(p.AccountContextParams.Name, p.name); err != nil {
		return err
	}
	p.ac, err = s.ReadAccountClaim(p.AccountContextParams.Name)
	return err
}

func (p *ReIssueUserParams) PostInteractive(_ ActionCtx) error {
	return nil
}

func (p *ReIssueUserParams) Validate(ctx ActionCtx) error {
	what := fmt.Sprintf("user %q", p.name)

	// without -K the current issuer signs, never another key
	if !p.withKey {
		kp, err := issuerKeyForResign(ctx, "reissue", what, p.claim.Issuer, reissueUserHint)
		if err != nil {
			return err
		}
		p.signerKP = kp
	}
	if err := p.SignerParams.ResolveWithPriority(ctx, p.claim.Issuer); err != nil {
		return err
	}
	oc, err := ctx.StoreCtx().Store.ReadOperatorClaim()
	if err != nil {
		return err
	}
	strict := oc.StrictSigningKeyUsage || p.ac.StrictSigningKeyUsage
	if err := checkAccountSigner(p.signerKP, p.ac, strict, p.AccountContextParams.Name, "users"); err != nil {
		if !p.withKey {
			return fmt.Errorf("unable to reissue %s with its issuer: %w - %s", what, err, reissueUserHint)
		}
		return err
	}

	// the scope rules, checked on a copy as the scope check sets the issuer
	uc := *p.claim
	if p.scopeChange, err = userScopeDowngradeWarning(p.ac, p.claim.Issuer, p.signerKP, &uc); err != nil {
		return err
	}
	if err := checkUserForScope(ctx, p.AccountContextParams.Name, p.signerKP, &uc); err != nil {
		return fmt.Errorf("unable to reissue %s: %w", what, err)
	}

	// pick the algorithm and check it against the signer before any key is made
	var alg nkeys.Alg
	if p.newKeyPath != "" {
		if p.newUserKP, err = resolveGivenUserSeed(p.newKeyPath); err != nil {
			return fmt.Errorf("invalid --new-key: %w", err)
		}
		alg = p.newUserKP.Algorithm()
	} else if alg, err = parseSigningAlg(p.algStr, p.signerKP.Algorithm()); err != nil {
		return err
	}
	if alg.IsPostQuantum() && !p.signerKP.Algorithm().IsPostQuantum() {
		sid, _ := p.signerKP.ID()
		return fmt.Errorf("the %s key %q can't sign a post-quantum user - pass -K with a post-quantum key of the account, or --alg ed25519",
			p.signerKP.Algorithm().String(), sid)
	}
	if p.newUserKP == nil {
		if p.newUserKP, err = nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, alg); err != nil {
			return err
		}
		p.newKeyGen = true
	}
	newID, err := p.newUserKP.ID()
	if err != nil {
		return err
	}
	if newID == p.claim.Subject {
		return errors.New("the new user key matches the current user key")
	}
	if !p.newKeyGen {
		users, problems := usersWithKey(ctx.StoreCtx().Store, newID)
		if len(users) > 0 {
			return fmt.Errorf("invalid --new-key: the key %q is already used by %s", newID, strings.Join(users, ", "))
		}
		if len(problems) > 0 {
			return fmt.Errorf("invalid --new-key: unable to check that no other user has the key %q: %s", newID, strings.Join(problems, "; "))
		}
	}
	if old := nkeys.Algorithm(p.claim.Subject); p.algStr == "" && p.newKeyPath == "" && old != alg {
		p.algChange = fmt.Sprintf("the user key changes algorithm from %s to the signer's %s; pass --alg %s to keep it",
			old.String(), alg.String(), strings.ToLower(old.String()))
	}
	return nil
}

// resolveGivenUserSeed resolves a user seed, or a path to a file with one,
// given on a flag. It never looks the key up in the keystore.
func resolveGivenUserSeed(val string) (nkeys.KeyPair, error) {
	kp, err := store.ResolveKey(val)
	if err != nil || kp == nil {
		return nil, fmt.Errorf("unable to resolve user key %s - give a seed or a path to a seed file", redactKeyArg(val))
	}
	if !store.KeyPairTypeOk(nkeys.PrefixByteUser, kp) {
		actualType, _ := store.KeyType(kp)
		return nil, fmt.Errorf("supplied key (%s) is not a valid user key", actualType.String())
	}
	if _, err := kp.Seed(); err != nil {
		return nil, errors.New("a public key is not enough - give a seed or a path to a seed file")
	}
	return kp, nil
}

func (p *ReIssueUserParams) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	r.ReportSum = false
	s := ctx.StoreCtx().Store
	ks := ctx.StoreCtx().KeyStore
	defer p.newUserKP.Wipe()

	oldID := p.claim.Subject
	newID, err := p.newUserKP.ID()
	if err != nil {
		return nil, err
	}
	newPub, err := p.newUserKP.PublicKey()
	if err != nil {
		return nil, err
	}
	uc, err := p.claim.ChangeIdentity(newPub)
	if err != nil {
		return nil, err
	}
	signerID, err := p.signerKP.ID()
	if err != nil {
		return nil, err
	}
	setUserIssuerAccount(uc, p.ac, signerID)
	token, err := uc.Encode(p.signerKP)
	if err != nil {
		return nil, fmt.Errorf("failed to sign reissued user jwt: %w", err)
	}

	// only a generated key is stored; a key given with --new-key is the user's
	// secret and is never persisted
	if p.newKeyGen {
		if _, err := ks.Store(p.newUserKP); err != nil {
			return nil, fmt.Errorf("failed to store new user key: %w", err)
		}
		r.AddOK("generated and stored new user key %q (%s)", newID, p.newUserKP.Algorithm().String())
	}
	if p.algChange != "" {
		r.AddWarning("%s", p.algChange)
	}
	if p.scopeChange != "" {
		r.AddWarning("%s", p.scopeChange)
	}

	rs, err := s.StoreClaim([]byte(token))
	if rs != nil {
		r.Add(rs)
	}
	if err != nil {
		// leave no orphan seed behind
		if p.newKeyGen {
			_ = ks.Remove(newID)
		}
		r.AddFromError(err)
		return r, err
	}
	r.AddOK("reissued user %q in account %q with key %s (%s), signed by %q",
		p.name, p.AccountContextParams.Name, newID, p.newUserKP.Algorithm().String(), signerID)

	// the old creds file holds the outgoing seed, so it's rewritten or removed
	err = errors.New("the new user key is not in the keystore")
	if p.newKeyGen {
		var d []byte
		if d, err = GenerateConfig(s, p.AccountContextParams.Name, p.name, p.newUserKP); err == nil {
			var fp string
			if fp, err = ks.MaybeStoreUserCreds(p.AccountContextParams.Name, p.name, d); err == nil {
				r.AddOK("generated user creds file %#q", AbbrevHomePaths(fp))
			}
		}
		if err != nil {
			r.AddError("unable to save creds: %v", err)
		}
	} else {
		r.AddOK("creds were not written: the key given with --new-key is user-managed and not stored - build the creds from the seed you hold "+
			"(nsc describe user -a %s -n %s --raw prints the jwt), or import the seed with `nsc import keys --dir <dir>` and run `nsc generate creds -a %s -n %s`",
			p.AccountContextParams.Name, p.name, p.AccountContextParams.Name, p.name)
	}
	if err != nil {
		if fp := ks.GetUserCredsPath(p.AccountContextParams.Name, p.name); fp != "" {
			if rerr := os.Remove(fp); rerr != nil {
				r.AddError("unable to remove the stale creds file %#q: %v", AbbrevHomePaths(fp), rerr)
			} else {
				r.AddWarning("removed the stale creds file %#q", AbbrevHomePaths(fp))
			}
		}
	}

	if ks.HasPrivateKey(oldID) {
		if users, problems := usersWithKey(s, oldID); len(users) > 0 {
			r.AddOK("kept the private key of the outgoing user key %q, still used by %s under the store root", oldID, strings.Join(users, ", "))
		} else if len(problems) > 0 {
			r.AddWarning("kept the private key of the outgoing user key %q, as users under the store root may still use it: %s", oldID, strings.Join(problems, "; "))
		} else if err := ks.Remove(oldID); err != nil {
			r.AddError("unable to remove the private key of the outgoing user key %q: %v", oldID, err)
		} else {
			r.AddOK("removed the private key of the outgoing user key %q from the keystore", oldID)
		}
	}
	r.AddOK("revocations are unchanged; creds with the outgoing key %q stay valid until it is revoked with `nsc revocations add-user -a %s -u %s`",
		oldID, p.AccountContextParams.Name, oldID)
	warnIfSigningWithRootKey(ctx, r, p.signerKP, p.AccountContextParams.Name)
	return r, nil
}

// usersWithKey returns the users, as operator/account/user, whose key is id,
// in every operator under the store root, as they share the keystore. s is the
// current store, which is read as is. problems lists what couldn't be read, so
// a user with the key may be missing from users.
func usersWithKey(s *store.Store, id string) (users []string, problems []string) {
	stores := []*store.Store{s}
	if config := GetConfig(); config != nil && config.StoreRoot != "" {
		for _, o := range config.ListOperators() {
			other, err := config.LoadStore(o)
			if err != nil {
				problems = append(problems, fmt.Sprintf("unable to load operator %q: %v", o, err))
				continue
			}
			if filepath.Clean(other.Dir) != filepath.Clean(s.Dir) {
				stores = append(stores, other)
			}
		}
	}
	for _, st := range stores {
		accounts, err := st.ListSubContainers(store.Accounts)
		if err != nil {
			problems = append(problems, fmt.Sprintf("unable to list the accounts of operator %q: %v", st.GetName(), err))
			continue
		}
		for _, a := range accounts {
			names, err := st.ListEntries(store.Accounts, a, store.Users)
			if err != nil {
				problems = append(problems, fmt.Sprintf("unable to list the users of %s/%s: %v", st.GetName(), a, err))
				continue
			}
			for _, u := range names {
				uc, err := st.ReadUserClaim(a, u)
				if err != nil {
					problems = append(problems, fmt.Sprintf("unable to read user %s/%s/%s: %v", st.GetName(), a, u, err))
					continue
				}
				if uc.Subject == id {
					users = append(users, st.GetName()+"/"+a+"/"+u)
				}
			}
		}
	}
	return users, problems
}
