// Copyright 2018-2021 The NATS Authors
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
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

func createEditSkopedSkCmd() *cobra.Command {
	var params EditScopedSkParams
	cmd := &cobra.Command{
		Use:   "signing-key",
		Short: "Edit a scoped signing key or promote a signing key to be scoped",
		Long: `# Edit permissions associated with the account (n) signing key (sk):
nsc edit signing-key --account <n> --sk <sk> --allow-pubsub <subject>,...
nsc edit signing-key --account <n> --sk <sk> --allow-pub <subject>,...
nsc edit signing-key --account <n> --sk <sk> --allow-sub <subject>,...

# Add a new scoped signing key with a copy of the scope of a signing key, named
# by its public key, ID or role.
# The copy needs a role of its own (--role), one no other key uses, so a role
# keeps naming a single key. The description is copied. The new key's algorithm
# defaults to the account's (--alg to change it). Permission and limit flags are
# refused with --copy; edit the new key afterwards. Where several keys share a
# role, --sk <role> and -K <role> are refused: pass the key's public key or ID:
nsc edit signing-key --account <n> --copy <key|role> --role <role> [--alg <alg>]
`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}
	cmd.Flags().StringVarP(&params.role, "role", "", "", "role associated with the signing key scope")
	cmd.Flags().StringVarP(&params.description, "description", "", "", "user description associated with the role")
	params.sk.BindFlagsForOne("sk", "", nkeys.PrefixByteAccount, cmd)
	cmd.Flags().StringVar(&params.algStr, "alg", "", signingAlgUsage)
	cmd.Flags().StringVar(&params.copySrc, "copy", "", "add a new scoped signing key with a copy of the scope of this signing key (public key, ID or role), under a new --role no other key uses; the seed is stored")
	params.AccountContextParams.BindFlags(cmd)
	params.UserPermissionLimits.BindFlags(cmd)
	return cmd
}

func init() {
	editCmd.AddCommand(createEditSkopedSkCmd())
}

type EditScopedSkParams struct {
	sk          SigningKeysParams
	skName      string
	algStr      string
	role        string
	description string
	claim       *jwt.AccountClaims
	copy        bool
	copySrc     string
	copyFrom    *jwt.UserScope
	copyAlg     nkeys.Alg
	UserPermissionLimits
	AccountContextParams
	SignerParams
}

func (p *EditScopedSkParams) SetDefaults(ctx ActionCtx) error {
	p.skName = NameFlagOrArgument(p.skName, ctx)
	p.copy = ctx.AnySet("copy")
	if err := p.AccountContextParams.SetDefaults(ctx); err != nil {
		return err
	}
	p.SignerParams.SetDefaults(nkeys.PrefixByteOperator, true, ctx)

	// allow the user to enter inputs in lc
	for i, v := range p.connTypes {
		p.connTypes[i] = strings.ToUpper(v)
	}

	return nil
}

func (p *EditScopedSkParams) PreInteractive(ctx ActionCtx) error {
	return nil
}

func (p *EditScopedSkParams) Load(ctx ActionCtx) error {
	var err error

	if err = p.AccountContextParams.Validate(ctx); err != nil {
		return err
	}

	p.claim, err = ctx.StoreCtx().Store.ReadAccountClaim(p.AccountContextParams.Name)
	if err != nil {
		return err
	}

	if p.copy {
		return p.loadCopy(ctx)
	}

	alg, err := parseSigningAlg(p.algStr, signingAlgFromKey(p.claim.PrincipalPublicKey()))
	if err != nil {
		return err
	}
	p.sk.SetAlg(alg)

	if p.sk.Empty() && p.role != "" {
		kp, err := keyForRoleEdit(ctx.StoreCtx().KeyStore, p.claim, p.role)
		if err != nil {
			return err
		}
		if kp != nil {
			s, err := kp.PublicKey()
			if err != nil {
				return err
			}
			p.sk.paths = append(p.sk.paths, s)
		}
	}

	// try to normalize the values
	if err := p.sk.Valid(); err != nil {
		// if we are not valid, that means we didn't get a sk or "generate"
		if len(p.sk.paths) > 0 {
			// try that as a scope role
			kp, err := keyForRoleEdit(ctx.StoreCtx().KeyStore, p.claim, p.sk.paths[0])
			if err != nil {
				return err
			}
			if kp != nil {
				s, err := kp.PublicKey()
				if err != nil {
					return err
				}
				p.skName = s
			}
		}
	}

	if p.skName == "" {
		pks, err := p.sk.PublicKeys()
		if err != nil {
			return err
		}
		if len(pks) > 0 {
			p.skName = pks[0]
		} else {
			ctx.CurrentCmd().SilenceUsage = false
			return fmt.Errorf("signing key is required")
		}
	}

	if pub, ok := p.claim.ResolveKey(p.skName); ok && pub != p.claim.PrincipalPublicKey() {
		p.skName = pub
	}
	s, found := p.claim.SigningKeys.GetScope(p.skName)
	if !found {
		kp, err := keyForRoleEdit(ctx.StoreCtx().KeyStore, p.claim, p.skName)
		if err != nil {
			return err
		}
		if kp == nil {
			// Couldn't find key by role name.
			// Try resolving seed, public key, or filepath.
			kp, err = store.ResolveKey(p.skName)
			if err != nil {
				return err
			}
		}
		if kp == nil {
			// Still don't have a key pair, give up.
			return fmt.Errorf("signing-key not found")
		}

		p.skName, err = kp.PublicKey()
		if err != nil {
			return fmt.Errorf("signing-key public key error: %s", err)
		}
	}
	if s == nil {
		s = &jwt.UserScope{}
	}

	// if the signing key has an allowed connection type in lowercase fix it
	for i, v := range s.(*jwt.UserScope).Template.AllowedConnectionTypes {
		s.(*jwt.UserScope).Template.AllowedConnectionTypes[i] = strings.ToUpper(v)
	}

	return p.UserPermissionLimits.Load(ctx, s.(*jwt.UserScope).Template)
}

func (p *EditScopedSkParams) PostInteractive(ctx ActionCtx) error {
	return nil
}

func (p *EditScopedSkParams) Validate(ctx ActionCtx) error {
	if p.copy {
		return p.validateCopy(ctx)
	}
	if err := p.UserPermissionLimits.Validate(ctx); err != nil {
		return err
	}

	if accountHasPQKeys(p.claim) || nkeys.Algorithm(p.skName).IsPostQuantum() {
		p.SignerParams.SetRequirePostQuantum(true)
	}
	if err := p.SignerParams.ResolveWithPriority(ctx, p.claim.Issuer); err != nil {
		return err
	}

	return nil
}

func (p *EditScopedSkParams) Run(ctx ActionCtx) (store.Status, error) {
	if p.copy {
		return p.runCopy(ctx)
	}
	r := store.NewDetailedReport(true)
	r.ReportSum = false
	scope, _ := p.claim.SigningKeys.GetScope(p.skName)
	if scope == nil {
		scope = jwt.NewUserScope()
		scope.(*jwt.UserScope).Key = p.skName
	}
	if ctx.AnySet("role") {
		scope.(*jwt.UserScope).Role = p.role
	}
	if ctx.AnySet("description") {
		scope.(*jwt.UserScope).Description = p.description
	}
	s, err := p.UserPermissionLimits.Run(ctx, &(scope.(*jwt.UserScope).Template))
	if err != nil {
		return nil, err
	}
	if s != nil {
		r.Add(s.Details...)
	}
	p.claim.SigningKeys.AddScopedSigner(scope)

	// we sign
	token, err := p.claim.Encode(p.signerKP)
	if err != nil {
		return nil, err
	}

	// if the signer is not allowed, the store will reject
	rs, err := ctx.StoreCtx().Store.StoreClaim([]byte(token))
	if rs != nil {
		r.Add(rs)
	}
	if err != nil {
		r.AddFromError(err)
	}
	if r.HasNoErrors() {
		r.AddOK("edited signing key %q", store.CanonicalKeyID(p.skName))
		if !ctx.StoreCtx().Store.IsManaged() {
			warnIfSigningWithRootKey(ctx, r, p.signerKP, "")
		}
	}
	return r, nil
}

// copyRefusedFlags returns the edit flags set on the command. --copy refuses
// them so the copy always matches its source.
func copyRefusedFlags(ctx ActionCtx) []string {
	// the permission and limit flags are whatever UserPermissionLimits binds
	var upl UserPermissionLimits
	probe := &cobra.Command{}
	upl.BindFlags(probe)
	names := []string{"description"}
	probe.Flags().VisitAll(func(f *pflag.Flag) {
		names = append(names, f.Name)
	})
	var set []string
	for _, n := range names {
		if ctx.AnySet(n) {
			set = append(set, "--"+n)
		}
	}
	return set
}

func (p *EditScopedSkParams) loadCopy(ctx ActionCtx) error {
	if set := copyRefusedFlags(ctx); len(set) > 0 {
		return fmt.Errorf("--copy copies the scope as is and can't be combined with %s; edit the new signing key afterwards", strings.Join(set, ", "))
	}
	// --copy names the source; --sk and the argument name a key to edit
	if p.skName != "" || len(p.sk.paths) > 0 {
		ctx.CurrentCmd().SilenceUsage = false
		return fmt.Errorf("--copy takes the signing key to copy (--copy <key|role>); --sk and an argument can't be combined with it")
	}
	src := p.copySrc
	if src == "" {
		ctx.CurrentCmd().SilenceUsage = false
		return fmt.Errorf("--copy requires the scoped signing key to copy (--copy <key|role>)")
	}
	if src == "generate" {
		return fmt.Errorf("--copy requires an existing scoped signing key, not %q", src)
	}

	// the source is a key of the account (full public key or canonical id),
	// a role name, or a seed or path that resolves to one
	key := ""
	if pub, ok := p.claim.ResolveKey(src); ok && p.claim.SigningKeys.Contains(pub) {
		key = pub
	} else if keys := keysByRole(p.claim, src); len(keys) > 1 {
		return sharedRoleError(src, keys)
	} else if len(keys) == 1 {
		// the source's seed isn't needed to copy its scope
		key = keys[0]
	} else if kp, err := store.ResolveKey(src); err == nil && kp != nil {
		if pub, err := kp.PublicKey(); err == nil {
			key = pub
		}
	}
	scope, found := p.claim.SigningKeys.GetScope(key)
	if key == "" || !found {
		return fmt.Errorf("%q is not a signing key of account %q", src, p.AccountContextParams.Name)
	}
	us, ok := scope.(*jwt.UserScope)
	if !ok || us == nil {
		return fmt.Errorf("signing key %q of account %q is not scoped: there is no scope to copy (add a key with `nsc edit account --sk generate`)",
			store.CanonicalKeyID(key), p.AccountContextParams.Name)
	}
	p.skName = us.Key
	p.copyFrom = us

	// a role names a single key, so the copy can't take a role another key uses
	if !ctx.AnySet("role") {
		p.role = us.Role
		if p.role != "" {
			ctx.CurrentCmd().SilenceUsage = false
			return fmt.Errorf("--copy requires --role <role> for the new signing key: a role names a single key, and %q already uses role %q", store.CanonicalKeyID(us.Key), us.Role)
		}
	}
	if keys := keysByRole(p.claim, p.role); p.role != "" && len(keys) > 0 {
		return fmt.Errorf("role %q is already used by signing key %q; pick a role no other key uses", p.role, store.CanonicalKeyID(keys[0]))
	}

	alg, err := parseSigningAlg(p.algStr, signingAlgFromKey(p.claim.PrincipalPublicKey()))
	if err != nil {
		return err
	}
	p.copyAlg = alg
	return nil
}

func (p *EditScopedSkParams) validateCopy(ctx ActionCtx) error {
	requirePQ := accountHasPQKeys(p.claim) || p.copyAlg.IsPostQuantum()
	p.SignerParams.SetRequirePostQuantum(requirePQ)
	if err := p.SignerParams.ResolveWithPriority(ctx, p.claim.Issuer); err != nil {
		return err
	}
	// jwt refuses a classical issuer on an account that lists a post-quantum
	// key, so refuse here, before the new key is created
	if requirePQ && p.signerKP != nil && !p.signerKP.Algorithm().IsPostQuantum() {
		id, _ := p.signerKP.ID()
		what := "account " + fmt.Sprintf("%q", p.AccountContextParams.Name) + " lists post-quantum keys, so it"
		if p.copyAlg.IsPostQuantum() {
			what = fmt.Sprintf("a %s signing key", p.copyAlg.String())
		}
		hint := "add a post-quantum operator signing key (`nsc edit operator --sk generate --alg mldsa44`) and re-sign with it (-K), or reissue the operator with `nsc reissue operator --alg mldsa44`"
		if ctx.StoreCtx().Store.IsManaged() {
			hint = "in a managed store the account signs its own JWT, so reissue the account with `nsc reissue account --alg mldsa44`"
		}
		if p.copyAlg.IsPostQuantum() {
			hint += ", or copy with --alg ed25519"
		}
		return fmt.Errorf("%s requires the account JWT to be re-signed by a post-quantum key, but the key that would re-sign account %q, %q, is %s: %s",
			what, p.AccountContextParams.Name, id, p.signerKP.Algorithm().String(), hint)
	}
	return nil
}

func (p *EditScopedSkParams) runCopy(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	r.ReportSum = false
	ks := ctx.StoreCtx().KeyStore

	kp, err := createPairWithAlg(nkeys.PrefixByteAccount, p.copyAlg, "signing key generation")
	if err != nil {
		return nil, err
	}
	pub, err := kp.PublicKey()
	if err != nil {
		return nil, err
	}
	id, err := kp.ID()
	if err != nil {
		return nil, err
	}

	scope := jwt.NewUserScope()
	scope.Key = pub
	scope.Role = p.role
	scope.Description = p.copyFrom.Description
	// a deep copy: editing either scope later must not change the other
	scope.Template = p.copyFrom.Template.Clone()
	p.claim.SigningKeys.AddScopedSigner(scope)

	token, err := p.claim.Encode(p.signerKP)
	if err != nil {
		return nil, err
	}
	if _, err := ks.Store(kp); err != nil {
		return nil, err
	}
	rs, err := ctx.StoreCtx().Store.StoreClaim([]byte(token))
	if rs != nil {
		r.Add(rs)
	}
	if err != nil {
		r.AddFromError(err)
	}
	if !r.HasNoErrors() {
		// a managed store keeps the edit locally when the push fails: if the
		// local jwt lists the new key, its seed stays so a later push works
		if ac, rerr := ctx.StoreCtx().Store.ReadAccountClaim(p.AccountContextParams.Name); rerr == nil && ac.SigningKeys.Contains(pub) {
			r.AddWarning("signing key %q was added locally and its seed is stored, but the account jwt wasn't synchronized: run `nsc push -a %s`", id, p.AccountContextParams.Name)
			return r, err
		}
		// nothing was written: leave no orphan seed behind
		_ = ks.Remove(id)
		return r, err
	}
	r.AddOK("added signing key %q (%s) with a copy of the scope of %q", id, p.copyAlg.String(), store.CanonicalKeyID(p.skName))
	if pub != id {
		r.AddOK("signing key %q public key: %s", id, pub)
	}
	if scope.Role != "" {
		r.AddOK("signing key %q has role %q", id, scope.Role)
	}
	if !ctx.StoreCtx().Store.IsManaged() {
		warnIfSigningWithRootKey(ctx, r, p.signerKP, "")
	}
	return r, nil
}
