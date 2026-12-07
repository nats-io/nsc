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
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

func createReIssueAccountCmd() *cobra.Command {
	var params ReIssueAccountParams
	cmd := &cobra.Command{
		Use:   "account",
		Short: "Roll over an account to a new post-quantum identity with succession consent",
		Long: `Re-issues an account with a new post-quantum identity key (ML-DSA), attaching a
signed SuccessionClaims consent token from the outgoing account principal key so
nats-server preserves JetStream storage and cross-account wiring across the rollover.

By default, the outgoing account key is retained as an unscoped signing key so
existing users and auth-callout services continue working during migration.`,
		Example:      `nsc reissue account -n A --alg mldsa44`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}

	cmd.Flags().StringVarP(&params.AccountContextParams.Name, "name", "n", "", "account to reissue")
	cmd.Flags().StringVarP(&params.accountFlag, "account", "a", "", "account to reissue")
	cmd.Flags().StringVar(&params.algStr, "alg", "", "post-quantum key algorithm (mldsa44, mldsa65, mldsa87)")
	cmd.Flags().BoolVar(&params.convertToSigningKey, "convert-to-signing-key", true, "retain outgoing account key as a signing key for seamless transition")
	cmd.Flags().StringVar(&params.expires, "expires", "30d", "succession consent token enrollment expiry (e.g. 24h, 30d, yyyy-mm-dd)")
	cmd.Flags().StringVar(&params.authExpires, "auth-expires", "", "optional legacy auth/callout cutoff expiry (e.g. 90d, 180d, yyyy-mm-dd)")
	cmd.Flags().StringVar(&params.audience, "audience", "", "operator ID audience for succession consent (defaults to current operator)")
	cmd.Flags().StringVar(&params.newKeyPath, "new-key", "", "optional seed or path to seed for the new successor account key")
	cmd.Flags().StringVar(&params.oldKeyPath, "old-key", "", "optional seed or path to seed for the outgoing account principal key")

	return cmd
}

func init() {
	reIssue.AddCommand(createReIssueAccountCmd())
}

type ReIssueAccountParams struct {
	AccountContextParams
	SignerParams
	accountFlag         string
	algStr              string
	convertToSigningKey bool
	expires             string
	authExpires         string
	audience            string
	newKeyPath          string
	oldKeyPath          string

	op          *jwt.OperatorClaims
	claim       *jwt.AccountClaims
	oldAccKP    nkeys.KeyPair
	newAccKP    nkeys.KeyPair
	opPrimaryKP nkeys.KeyPair
	newKeyGen   bool
	consentExp  int64
	authExpAt   int64
	audienceID  string
}

func (p *ReIssueAccountParams) SetDefaults(ctx ActionCtx) error {
	if p.AccountContextParams.Name == "" && p.accountFlag != "" {
		p.AccountContextParams.Name = p.accountFlag
	}
	p.AccountContextParams.Name = NameFlagOrArgument(p.AccountContextParams.Name, ctx)
	if err := p.AccountContextParams.SetDefaults(ctx); err != nil {
		return err
	}
	p.SignerParams.SetDefaults(nkeys.PrefixByteOperator, false, ctx)
	return nil
}

func (p *ReIssueAccountParams) PreInteractive(ctx ActionCtx) error {
	return p.AccountContextParams.Edit(ctx)
}

func (p *ReIssueAccountParams) Load(ctx ActionCtx) error {
	if err := p.AccountContextParams.Validate(ctx); err != nil {
		return err
	}
	s := ctx.StoreCtx().Store
	if s.IsManaged() {
		return errors.New("reissue account is only supported in non-managed stores")
	}
	var err error
	p.op, err = s.ReadOperatorClaim()
	if err != nil {
		return err
	}
	p.claim, err = s.ReadAccountClaim(p.AccountContextParams.Name)
	if err != nil {
		return err
	}
	return nil
}

func (p *ReIssueAccountParams) PostInteractive(_ ActionCtx) error {
	return nil
}

func (p *ReIssueAccountParams) resolveSeedKey(val string, expected nkeys.PrefixByte, ks store.KeyStore) (nkeys.KeyPair, error) {
	kp, err := store.ResolveKey(val)
	if err != nil || kp == nil {
		if store.IsPublicKey(expected, val) {
			if kkp, kerr := ks.GetKeyPair(val); kerr == nil && kkp != nil {
				kp = kkp
				err = nil
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if kp == nil {
		return nil, fmt.Errorf("unable to resolve %s key", expected.String())
	}
	if !store.KeyPairTypeOk(expected, kp) {
		if strings.HasPrefix(strings.TrimSpace(val), "S") {
			return nil, fmt.Errorf("provided seed is not a valid %s key", expected.String())
		}
		return nil, fmt.Errorf("key %q is not a valid %s key", val, expected.String())
	}
	if _, err := kp.Seed(); err != nil {
		return nil, fmt.Errorf("private seed is required for %s key", expected.String())
	}
	return kp, nil
}

func (p *ReIssueAccountParams) Validate(ctx ActionCtx) error {
	if !nkeys.Algorithm(p.op.Subject).IsPostQuantum() {
		return errors.New("post-quantum account rollover requires a post-quantum operator; run 'nsc reissue operator --alg mldsa44 --convert-to-signing-key' first")
	}

	if len(p.claim.Predecessors) >= jwt.MaxPredecessorChain {
		return fmt.Errorf("account %q has reached the maximum predecessor chain length (%d)", p.claim.Name, jwt.MaxPredecessorChain)
	}

	ks := ctx.StoreCtx().KeyStore

	// If --private-key (-K) was supplied with an account seed and --new-key was not set,
	// treat -K as the new successor account key and resolve the operator signer from keystore.
	origKeyPathFlag := KeyPathFlag
	if p.newKeyPath == "" && KeyPathFlag != "" {
		if kp, err := p.resolveSeedKey(KeyPathFlag, nkeys.PrefixByteAccount, ks); err == nil {
			p.newAccKP = kp
			KeyPathFlag = ""
		}
	}
	err := p.SignerParams.Resolve(ctx)
	KeyPathFlag = origKeyPathFlag
	if err != nil {
		return fmt.Errorf("failed to resolve operator signing key: %w", err)
	}
	if p.signerKP == nil {
		return errors.New("operator signing key is required")
	}
	opSigners, err := GetOperatorSigners(ctx)
	if err != nil {
		return err
	}
	ok, err := ValidSigner(p.signerKP, opSigners)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("invalid operator signer for account")
	}
	if !p.signerKP.Algorithm().IsPostQuantum() {
		return errors.New("account rollover must be signed by a post-quantum operator key")
	}

	// Resolve the outgoing account principal key (required to sign SuccessionClaims).
	if p.oldKeyPath != "" {
		p.oldAccKP, err = p.resolveSeedKey(p.oldKeyPath, nkeys.PrefixByteAccount, ks)
		if err != nil {
			return fmt.Errorf("failed to load outgoing account key: %w", err)
		}
	} else {
		p.oldAccKP, err = ks.GetKeyPair(p.claim.Subject)
		if err != nil || p.oldAccKP == nil {
			return fmt.Errorf("outgoing account private key %q not found in keystore (provide --old-key)", p.claim.Subject)
		}
		if _, err := p.oldAccKP.Seed(); err != nil {
			return fmt.Errorf("outgoing account private key %q does not contain a seed", p.claim.Subject)
		}
	}
	if !store.Match(p.claim.Subject, p.oldAccKP) {
		return fmt.Errorf("outgoing account key does not match account subject %q", p.claim.Subject)
	}

	if p.convertToSigningKey {
		if scope, has := p.claim.SigningKeys.GetScope(p.claim.Subject); has && scope != nil {
			return fmt.Errorf("outgoing account key %q is registered as a scoped signing key and cannot be a predecessor", p.claim.Subject)
		}
	}

	// Resolve or validate the new successor account key.
	if p.newKeyPath != "" {
		p.newAccKP, err = p.resolveSeedKey(p.newKeyPath, nkeys.PrefixByteAccount, ks)
		if err != nil {
			return fmt.Errorf("failed to load new account key: %w", err)
		}
	}
	if p.newAccKP != nil {
		if !p.newAccKP.Algorithm().IsPostQuantum() {
			return errors.New("new account key must use a post-quantum algorithm (ML-DSA)")
		}
		newID, err := p.newAccKP.ID()
		if err != nil {
			return err
		}
		if p.claim.HasAccountID(newID) {
			return errors.New("new account key must differ from the current account key and all predecessors")
		}
		if p.claim.SigningKeys.Contains(newID) {
			return fmt.Errorf("new account key %q is already a signing key of account %q", newID, p.claim.Name)
		}
		// Prevent reusing an identity or signing key belonging to another account in this operator store.
		s := ctx.StoreCtx().Store
		if accNames, lerr := s.ListSubContainers(store.Accounts); lerr == nil {
			for _, name := range accNames {
				if name == p.claim.Name {
					continue
				}
				if other, rerr := s.ReadAccountClaim(name); rerr == nil && other != nil {
					if other.HasAccountID(newID) || other.SigningKeys.Contains(newID) {
						return fmt.Errorf("new account key %q is already in use by account %q", newID, name)
					}
				}
			}
		}
	} else {
		defaultAlg := nkeys.AlgMLDSA44
		if curAlg := signingAlgFromKey(p.claim.Subject); curAlg.IsPostQuantum() {
			defaultAlg = curAlg
		}
		alg, err := parseSigningAlg(p.algStr, defaultAlg)
		if err != nil {
			return err
		}
		if !alg.IsPostQuantum() {
			return fmt.Errorf("account rollover target algorithm must be post-quantum (mldsa44, mldsa65, mldsa87), got %q", alg.String())
		}
		p.newAccKP, err = nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
		if err != nil {
			return fmt.Errorf("failed to generate new account key: %w", err)
		}
		p.newKeyGen = true
	}

	// Validate --expires (succession consent enrollment window).
	exp, err := ParseExpiry(p.expires)
	if err != nil {
		return fmt.Errorf("invalid --expires %q: %w", p.expires, err)
	}
	now := time.Now().UTC().Unix()
	if exp <= now {
		return fmt.Errorf("--expires %q must resolve to a bounded future timestamp", p.expires)
	}
	p.consentExp = exp

	// Validate optional --auth-expires.
	if p.authExpires != "" {
		authExp, err := ParseExpiry(p.authExpires)
		if err != nil {
			return fmt.Errorf("invalid --auth-expires %q: %w", p.authExpires, err)
		}
		if authExp <= now {
			return fmt.Errorf("--auth-expires %q must resolve to a bounded future timestamp", p.authExpires)
		}
		p.authExpAt = authExp
	}

	// If rolling the operator's system account, require the operator primary seed upfront
	// so we never store the rolled account while leaving operator.SystemAccount stale.
	if p.op.SystemAccount == p.claim.Subject {
		opPrimaryKP := p.signerKP
		if !store.Match(p.op.Subject, opPrimaryKP) {
			opPrimaryKP, err = ks.GetKeyPair(p.op.Subject)
			if err != nil || opPrimaryKP == nil {
				return fmt.Errorf("rolling system account %q requires operator primary private key %q in keystore", p.claim.Name, p.op.Subject)
			}
			if _, serr := opPrimaryKP.Seed(); serr != nil {
				return fmt.Errorf("operator primary key %q does not contain a private seed", p.op.Subject)
			}
		}
		p.opPrimaryKP = opPrimaryKP
	}

	// Validate audience (defaults to operator canonical ID).
	p.audienceID = p.op.Subject
	if p.audience != "" {
		p.audienceID = store.CanonicalKeyID(p.audience)
		if !nkeys.IsValidOperatorID(p.audienceID) {
			return fmt.Errorf("invalid --audience %q: must be a valid operator ID", p.audience)
		}
	}

	return nil
}

func (p *ReIssueAccountParams) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	s := ctx.StoreCtx().Store
	ks := ctx.StoreCtx().KeyStore

	oldID := p.claim.Subject
	oldPub, err := p.oldAccKP.PublicKey()
	if err != nil {
		return nil, err
	}
	newID, err := p.newAccKP.ID()
	if err != nil {
		return nil, err
	}
	newPub, err := p.newAccKP.PublicKey()
	if err != nil {
		return nil, err
	}

	if _, err := ks.Store(p.newAccKP); err != nil {
		return nil, fmt.Errorf("failed to store new account key: %w", err)
	}
	if p.newKeyGen {
		r.AddOK("generated and stored new account key %q (%s)", newID, p.newAccKP.Algorithm().String())
	}

	// Create and sign the SuccessionClaims consent token with the outgoing account principal key.
	sc := jwt.NewSuccessionClaims(newID)
	sc.Audience = p.audienceID
	sc.Expires = p.consentExp
	consentToken, err := sc.Encode(p.oldAccKP)
	if err != nil {
		return nil, fmt.Errorf("failed to sign succession consent token: %w", err)
	}

	linkedAt := time.Now().UTC().Unix()
	if len(p.claim.Predecessors) > 0 {
		if last := p.claim.Predecessors[len(p.claim.Predecessors)-1].LinkedAt; linkedAt < last {
			linkedAt = last
		}
	}
	if linkedAt >= p.consentExp {
		return nil, errors.New("succession consent expiry must be after current time")
	}
	if p.authExpAt > 0 && linkedAt >= p.authExpAt {
		return nil, errors.New("--auth-expires must be after linked_at")
	}

	p.claim.Predecessors = append(p.claim.Predecessors, jwt.AccountPredecessor{
		Account:     oldID,
		Token:       consentToken,
		LinkedAt:    linkedAt,
		AuthExpires: p.authExpAt,
	})

	if p.convertToSigningKey {
		p.claim.SigningKeys.Add(oldPub)
	}

	p.claim.Subject = newID
	p.claim.PublicKey = newPub

	accJWT, err := p.claim.Encode(p.signerKP)
	if err != nil {
		return nil, fmt.Errorf("failed to encode rolled account jwt: %w", err)
	}
	if err := s.StoreRaw([]byte(accJWT)); err != nil {
		return nil, fmt.Errorf("failed to store rolled account jwt: %w", err)
	}
	ctx.StoreCtx().Account.PublicKey = newID

	r.AddOK("account %q rolled over from %s to %s (%s)", p.claim.Name, oldID, newID, p.newAccKP.Algorithm().String())
	r.AddOK("attached succession consent (audience %s, expires %s)", p.audienceID, UnixToDate(p.consentExp))
	if p.authExpAt > 0 {
		r.AddOK("set legacy auth cutoff to %s", UnixToDate(p.authExpAt))
	}
	if p.convertToSigningKey {
		r.AddOK("retained outgoing account key %q as signing key", oldID)
		if !p.oldAccKP.Algorithm().IsPostQuantum() && p.authExpAt == 0 {
			r.AddWarning("outgoing classical key %q was retained with no --auth-expires cutoff; remove it or set --auth-expires once users migrate", oldID)
		}
	}

	// If this account is the operator's system account, update and re-sign the operator JWT.
	if p.op.SystemAccount == oldID {
		p.op.SystemAccount = newID
		opJWT, err := p.op.Encode(p.opPrimaryKP)
		if err != nil {
			return r, fmt.Errorf("failed to re-sign operator jwt with updated system account: %w", err)
		}
		if err := s.StoreRaw([]byte(opJWT)); err != nil {
			return r, fmt.Errorf("failed to store updated operator jwt: %w", err)
		}
		r.AddOK("updated operator %q system_account to %s", p.op.Name, newID)
	}

	return r, nil
}
