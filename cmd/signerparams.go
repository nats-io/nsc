// Copyright 2018-2020 The NATS Authors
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
	"slices"
	"strings"

	"github.com/nats-io/jwt/v2"

	cli "github.com/nats-io/cliprompts/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
)

// SignerParams is shared UI for a signer (-K flag). The key
// for a signer is never generated and must be provided
type SignerParams struct {
	kind                          []nkeys.PrefixByte
	signerKP                      nkeys.KeyPair
	warnings                      []string
	prompt                        string
	allowOperatorRootInStrictMode bool
	requirePostQuantum            bool
}

// warnSharedRole notes which key a role shared by several signing keys
// resolved to, and which keys were passed over.
func (p *SignerParams) warnSharedRole(claim *jwt.AccountClaims, role string) {
	keys := keysByRole(claim, role)
	if len(keys) < 2 || p.signerKP == nil {
		return
	}
	chosen, err := p.signerKP.ID()
	if err != nil {
		return
	}
	var others []string
	for _, k := range keys {
		if id := store.CanonicalKeyID(k); id != chosen {
			others = append(others, id)
		}
	}
	p.warnings = append(p.warnings, fmt.Sprintf("role %q is held by %d signing keys; signed with %q (post-quantum first, then lowest key ID), not %s",
		role, len(keys), chosen, strings.Join(others, ", ")))
}

// signerWarnings returns the warnings noted while resolving the signer.
func (p *SignerParams) signerWarnings() []string {
	return p.warnings
}

func (p *SignerParams) SetAllowOperatorRootInStrictMode(allow bool) {
	p.allowOperatorRootInStrictMode = allow
}

func (p *SignerParams) SetRequirePostQuantum(req bool) {
	p.requirePostQuantum = req
}

func (p *SignerParams) SetDefaults(kind nkeys.PrefixByte, allowManaged bool, ctx ActionCtx) {
	p.kind = append(p.kind, kind)
	if allowManaged && ctx.StoreCtx().Store.IsManaged() && kind == nkeys.PrefixByteOperator {
		p.kind = append(p.kind, nkeys.PrefixByteAccount)
	}
}

func (p *SignerParams) SetPrompt(message string) {
	p.prompt = message
}

func (p *SignerParams) SelectFromSigners(ctx ActionCtx, signers []string) error {
	// build a list of the signing keys
	// allow selecting a key from the ones we have
	var notFound []string
	var keys []nkeys.KeyPair
	var choices []string

	ks := ctx.StoreCtx().KeyStore
	for _, s := range signers {
		if kp, err := ks.GetKeyPair(s); kp != nil && err == nil {
			keys = append(keys, kp)
			choices = append(choices, s)
		} else {
			notFound = append(notFound, s)
		}
	}
	// if we have more than one key, we prompt
	if len(keys) == 1 && len(notFound) == 0 {
		return p.setSigner(keys[0])
	} else {
		// maybe add an option for asking for one we don't have
		idx := -1
		if len(notFound) > 0 {
			idx = len(choices)
			choices = append(choices, "Other...")
		}
		if len(choices) == 0 {
			return fmt.Errorf("no signing keys available")
		}
		// pick a key
		if p.prompt == "" {
			p.prompt = "select the key to use for signing"
		}
		choice, err := cli.Select(p.prompt, choices[0], choices)
		if err != nil {
			return err
		}
		// if it is the extra option, ask for a path/key
		if idx != -1 && choice == idx {
			kinds := []string{}
			for _, kind := range p.kind {
				kinds = append(kinds, kind.String())
			}
			label := fmt.Sprintf("path to signer %s nkey or nkey", kinds)
			// key must be one from signing keys
			KeyPathFlag, err = cli.Prompt(label, "", cli.Val(SeedNKeyValidatorMatching(signers, p.kind...)))
			if err != nil {
				return err
			}
			p.signerKP, err = ctx.StoreCtx().ResolveKey(KeyPathFlag, p.kind...)
			return err
		} else {
			// they picked one
			return p.setSigner(keys[choice])
		}
	}
}

// setSigner makes kp the signer if it is one of the kinds that can sign, or
// any key when no kinds are set. A rejected key leaves the signer unset.
func (p *SignerParams) setSigner(kp nkeys.KeyPair) error {
	if len(p.kind) > 0 && !slices.ContainsFunc(p.kind, func(kind nkeys.PrefixByte) bool {
		return store.KeyPairTypeOk(kind, kp)
	}) {
		return fmt.Errorf("unexpected resolved keytype type")
	}
	p.signerKP = kp
	return nil
}

func (p *SignerParams) Edit(ctx ActionCtx) error {
	var err error
	sctx := ctx.StoreCtx()
	p.signerKP, _ = sctx.ResolveKey(KeyPathFlag, p.kind...)

	if p.signerKP != nil && ctx.StoreCtx().Store.IsManaged() {
		return nil
	}

	// build a list of the signing keys
	var signers []string
	if KeyPathFlag == "" {
		signers, err = p.getSigners(ctx)
		if err != nil {
			return err
		}
	}
	if err := p.SelectFromSigners(ctx, signers); err != nil {
		return err
	}

	return nil
}

func (p *SignerParams) getSigners(ctx ActionCtx) ([]string, error) {
	sctx := ctx.StoreCtx()
	ks := sctx.KeyStore
	oc, err := ctx.StoreCtx().Store.ReadOperatorClaim()
	if err != nil {
		return nil, err
	}

	var signers []string
	for _, kind := range p.kind {
		switch kind {
		case nkeys.PrefixByteOperator:
			KeyPathFlag = ks.GetKeyPath(sctx.Operator.PublicKey)
			sgnrs, err := ctx.StoreCtx().GetOperatorKeys()
			if err != nil {
				return nil, err
			}
			if oc.StrictSigningKeyUsage && !p.allowOperatorRootInStrictMode {
				if len(sgnrs) > 1 {
					sgnrs = sgnrs[1:]
				} else {
					sgnrs = []string{}
				}
			}
			signers = append(signers, sgnrs...)
		case nkeys.PrefixByteAccount:
			accKeyForPath := sctx.Account.PublicKey
			accStrict := false
			if sctx.Account.Name != "" {
				if ac, err := sctx.Store.ReadAccountClaim(sctx.Account.Name); err == nil && ac != nil {
					if pid := ac.PrincipalID(); pid != "" {
						accKeyForPath = pid
					}
					accStrict = ac.StrictSigningKeyUsage
				}
			}
			KeyPathFlag = ks.GetKeyPath(accKeyForPath)
			sgnrs, err := ctx.StoreCtx().GetAccountKeys(sctx.Account.Name)
			if err != nil {
				return nil, err
			}
			// Enforce strict signing key usage for account child signers (users/activations).
			// When len(p.kind) > 1 (managed account CSR self-signing), only operator-level
			// strict mode strips the account principal key as before.
			if oc.StrictSigningKeyUsage || (accStrict && len(p.kind) == 1) {
				if len(sgnrs) > 1 {
					sgnrs = sgnrs[1:]
				} else {
					sgnrs = []string{}
				}
			}
			signers = append(signers, sgnrs...)
		}
	}
	return signers, nil
}

func (p *SignerParams) Resolve(ctx ActionCtx) error {
	return p.ResolveWithPriority(ctx, "")
}

// ResolveForAccount resolves the key that signs the account claim ac. jwt does
// not let a classical key sign a claim that has post-quantum keys. For such a
// claim, the post-quantum signers go first.
func (p *SignerParams) ResolveForAccount(ctx ActionCtx, ac *jwt.AccountClaims, preferKey string) error {
	if accountHasPQKeys(ac) {
		p.requirePostQuantum = true
	}
	return p.ResolveWithPriority(ctx, preferKey)
}

// keyByRoleName returns the first scoped signing key with role whose seed is in
// the keystore. Several keys can share a role (edit signing-key --copy), so the
// order is fixed: post-quantum keys first, then by canonical key ID.
func keyByRoleName(keyStore store.KeyStore, claim *jwt.AccountClaims, role string) nkeys.KeyPair {
	for _, key := range keysByRole(claim, role) {
		if kp, _ := keyStore.GetKeyPair(key); kp != nil {
			return kp
		}
	}
	return nil
}

// sharedRoleError refuses a role that more than one signing key holds where one
// key must be named.
func sharedRoleError(role string, keys []string) error {
	ids := make([]string, len(keys))
	for i, k := range keys {
		ids[i] = store.CanonicalKeyID(k)
	}
	return fmt.Errorf("role %q is held by %d signing keys (%s); name the key with --sk <key>", role, len(keys), strings.Join(ids, ", "))
}

// keyForRoleEdit returns the scoped signing key with role, for an edit. The seed
// must be in the keystore. A role held by several keys is refused: an edit must
// not pick one of them.
func keyForRoleEdit(keyStore store.KeyStore, claim *jwt.AccountClaims, role string) (nkeys.KeyPair, error) {
	keys := keysByRole(claim, role)
	if len(keys) > 1 {
		return nil, sharedRoleError(role, keys)
	}
	if len(keys) == 0 {
		return nil, nil
	}
	kp, _ := keyStore.GetKeyPair(keys[0])
	return kp, nil
}

// keysByRole lists the scoped signing keys of claim with role, post-quantum
// keys first, then by canonical key ID.
func keysByRole(claim *jwt.AccountClaims, role string) []string {
	var keys []string
	for key, v := range claim.SigningKeys {
		if v, ok := v.(*jwt.UserScope); ok && v.Role == role {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b string) int {
		ida, idb := store.CanonicalKeyID(a), store.CanonicalKeyID(b)
		pqa, pqb := nkeys.Algorithm(ida).IsPostQuantum(), nkeys.Algorithm(idb).IsPostQuantum()
		if pqa != pqb {
			if pqa {
				return -1
			}
			return 1
		}
		return strings.Compare(ida, idb)
	})
	return keys
}

func (p *SignerParams) ResolveWithPriority(ctx ActionCtx, preferKey string) error {
	if p.signerKP != nil {
		return nil
	}
	var err error
	// if they specified -K resolve or fail
	if KeyPathFlag != "" {
		// try to find key by role. on error try other methods
		if acc := ctx.StoreCtx().Account.Name; acc != "" {
			if claim, err := ctx.StoreCtx().Store.ReadAccountClaim(acc); err == nil {
				p.signerKP = keyByRoleName(ctx.StoreCtx().KeyStore, claim, KeyPathFlag)
				if p.signerKP != nil {
					p.warnSharedRole(claim, KeyPathFlag)
					return nil
				}
			}
		}
		// try to interpret as public key or canonical ID. on error try other methods
		if nkeys.IsValidPublicKey(KeyPathFlag) || nkeys.IsValidID(KeyPathFlag) {
			for _, k := range p.kind {
				if store.IsPublicKey(k, KeyPathFlag) {
					if kp, _ := ctx.StoreCtx().KeyStore.GetKeyPair(KeyPathFlag); kp != nil {
						p.signerKP = kp
						return nil
					}
				}
			}
		}
		// try file or seed
		p.signerKP, err = ctx.StoreCtx().ResolveKey(KeyPathFlag, p.kind...)
		if err != nil {
			return err
		}
		if p.signerKP == nil {
			signers, err := p.getSigners(ctx)
			if err != nil {
				return err
			}
			return fmt.Errorf("unable to resolve any of the following signing keys in the keystore: %s", strings.Join(signers, ", "))
		}
		return err
	}
	// if nothing specified, autoselect anything we can find
	signers, err := p.getSigners(ctx)
	if err != nil {
		return fmt.Errorf("error reading signers: %v", err)
	}
	if p.requirePostQuantum {
		var pqSigners []string
		for _, s := range signers {
			if nkeys.Algorithm(store.CanonicalKeyID(s)).IsPostQuantum() {
				pqSigners = append(pqSigners, s)
			}
		}
		if len(pqSigners) > 0 {
			signers = pqSigners
		}
	}
	preferID := store.CanonicalKeyID(preferKey)
	if !p.requirePostQuantum || nkeys.Algorithm(preferID).IsPostQuantum() {
		for _, s := range signers {
			if s == preferKey || s == preferID {
				signers = append([]string{s}, signers...)
				break
			}
		}
	}

	for _, s := range signers {
		if kp, err := ctx.StoreCtx().KeyStore.GetKeyPair(s); kp != nil && err == nil {
			return p.setSigner(kp)
		}
	}
	return fmt.Errorf("unable to resolve any of the following signing keys in the keystore: %s", strings.Join(signers, ", "))
}

func (p *SignerParams) ForceManagedAccountKey(ctx ActionCtx, kp nkeys.KeyPair) error {
	_ = p.Resolve(ctx)
	if !ctx.StoreCtx().Store.IsManaged() {
		return nil
	}
	if p.signerKP != nil && store.KeyPairTypeOk(nkeys.PrefixByteAccount, p.signerKP) {
		p.signerKP = nil
	}
	if p.signerKP != nil {
		return nil
	}
	// use the account as the signer, loading its seed if kp doesn't have it
	if pk, _ := kp.PrivateKey(); pk != nil {
		p.signerKP = kp
		return nil
	}
	pub, _ := kp.ID()
	skp, err := ctx.StoreCtx().KeyStore.GetKeyPair(pub)
	if err == nil && skp == nil {
		err = errors.New("not in the keystore")
	}
	if err != nil {
		return fmt.Errorf("unable to load the seed for account %q: %w", pub, err)
	}
	p.signerKP = skp
	return nil
}

// checkAccountSigner verifies that kp can sign for the account. what names the
// claims that the key signs, for the error message.
func checkAccountSigner(kp nkeys.KeyPair, ac *jwt.AccountClaims, strict bool, accName, what string) error {
	if kp == nil {
		return nil
	}
	id, err := kp.ID()
	if err != nil {
		return err
	}
	if strict && !ac.SigningKeys.Contains(id) {
		return fmt.Errorf("account %q requires %s to be signed with a signing key", accName, what)
	}
	if !ac.SigningKeys.Contains(id) && id != ac.PrincipalID() {
		return fmt.Errorf("key %q is not an authorized signer for account %q", id, accName)
	}
	return nil
}

// warnIfIssuedByOperatorRoot emits a best-practice warning when issuerID is the
// operator root key.
func warnIfIssuedByOperatorRoot(ctx ActionCtx, r *store.Report, issuerID string) {
	if oc, err := ctx.StoreCtx().Store.ReadOperatorClaim(); err == nil && issuerID == oc.Subject {
		r.AddWarning("signed using operator root key %q; best practice is to use an operator signing key (`nsc edit operator --sk generate --require-signing-keys`) and keep the operator root key offline", issuerID)
	}
}

// warnIfSigningWithRootKey emits a best-practice warning whenever a claim is
// signed directly by an operator or account principal root key instead of a
// dedicated signing key.
func warnIfSigningWithRootKey(ctx ActionCtx, r *store.Report, signerKP nkeys.KeyPair, accountName string) {
	if ctx == nil || r == nil || signerKP == nil || ctx.StoreCtx() == nil || ctx.StoreCtx().Store == nil {
		return
	}
	signerID, err := signerKP.ID()
	if err != nil || signerID == "" {
		return
	}
	if nkeys.IsValidOperatorID(signerID) {
		warnIfIssuedByOperatorRoot(ctx, r, signerID)
	} else if nkeys.IsValidAccountID(signerID) && accountName != "" {
		if ac, err := ctx.StoreCtx().Store.ReadAccountClaim(accountName); err == nil && ac != nil &&
			(signerID == ac.PrincipalID() || signerID == ac.Subject) && !ac.SigningKeys.Contains(signerID) {
			r.AddWarning("signed using account principal key %q; best practice is to use an account signing key (`nsc edit account %s --sk generate --require-signing-keys`) and keep the account principal key offline", signerID, accountName)
		}
	}
}
