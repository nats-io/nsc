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
	"path/filepath"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

func createReIssueAccountCmd() *cobra.Command {
	var params ReIssueAccountParams
	cmd := &cobra.Command{
		Use:   "account",
		Short: "Rotate an account's principal key to a new post-quantum key while keeping its account ID immutable",
		Long: `Rotates an account's active principal key to a new post-quantum ML-DSA key while
preserving the account's immutable canonical ID (sub), JetStream storage, imports/exports,
and operator system_account reference.

The command needs a non-managed store that holds the operator signing key and the
outgoing principal key. It updates the account principal key via SetPrincipal and signs
the updated AccountClaims with the operator.

In a managed store the operator key is not available. Ask the operator for the change
with "nsc csr create-id-change-request" instead.`,
		Example: `nsc reissue account -n A --alg mldsa44
nsc reissue account -n A --alg mldsa44 --convert-to-signing-key`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}

	cmd.Flags().StringVarP(&params.AccountContextParams.Name, "name", "n", "", "account to reissue")
	cmd.Flags().StringVarP(&params.accountFlag, "account", "a", "", "account to reissue")
	cmd.Flags().StringVar(&params.algStr, "alg", "", "post-quantum key algorithm (mldsa44, mldsa65, mldsa87)")
	cmd.Flags().BoolVar(&params.convertToSigningKey, "convert-to-signing-key", false, "turn the outgoing principal key into a signing key during the transition (forbidden under strict signing key mode)")
	cmd.Flags().StringVar(&params.newKeyPath, "new-key", "", "optional seed or path to seed for the incoming post-quantum account principal key")
	cmd.Flags().StringVar(&params.oldKeyPath, "old-key", "", "optional seed or path to seed for the outgoing account principal key")
	cmd.Flags().StringVarP(&params.outputFile, "output-file", "o", "", "write the reissued Account JWT to file ('--' for stdout)")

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
	newKeyPath          string
	oldKeyPath          string
	outputFile          string

	op        *jwt.OperatorClaims
	claim     *jwt.AccountClaims
	oldAccKP  nkeys.KeyPair
	newAccKP  nkeys.KeyPair
	newKeyGen bool
}

func (p *ReIssueAccountParams) SetDefaults(ctx ActionCtx) error {
	if p.AccountContextParams.Name != "" && p.accountFlag != "" && p.AccountContextParams.Name != p.accountFlag {
		return fmt.Errorf("conflicting account flags --name %q and --account %q", p.AccountContextParams.Name, p.accountFlag)
	}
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

func (p *ReIssueAccountParams) Validate(ctx ActionCtx) error {
	s := ctx.StoreCtx().Store
	ks := ctx.StoreCtx().KeyStore

	if s.IsManaged() {
		return fmt.Errorf("a managed store does not hold the operator key: ask the operator to change the identity of account %q with `nsc csr create-id-change-request -a %s`", p.claim.Name, p.claim.Name)
	}

	if !nkeys.Algorithm(p.op.Subject).IsPostQuantum() {
		return fmt.Errorf("account principal rotation requires a post-quantum operator; run `nsc reissue operator --alg mldsa44 --convert-to-signing-key` first")
	}

	if p.convertToSigningKey && (p.op.StrictSigningKeyUsage || p.claim.StrictSigningKeyUsage) {
		return errors.New("--convert-to-signing-key is not allowed when strict signing key usage is enabled")
	}

	// resolve the operator signer. when -K is omitted, prefer an authorized
	// post-quantum operator key so accounts still signed by a retained
	// classical O_old automatically upgrade to a PQ operator signer.
	if err := p.resolvePQOperatorSigner(ctx); err != nil {
		return err
	}

	oldPrincipalID := p.claim.PrincipalID()
	if oldPrincipalID == "" {
		return errors.New("stored account has no valid principal key")
	}

	// the outgoing account principal private key authorizes the rotation
	if err := p.resolveOldKey(ks, oldPrincipalID); err != nil {
		return err
	}
	if err := p.resolveNewKey(ks); err != nil {
		return err
	}
	if !p.newAccKP.Algorithm().IsPostQuantum() {
		return fmt.Errorf("incoming account principal key must be post-quantum (got %s)", p.newAccKP.Algorithm().String())
	}

	newID, err := p.newAccKP.ID()
	if err != nil {
		return err
	}
	if newID == oldPrincipalID {
		return errors.New("incoming account principal key matches current principal key")
	}
	if p.claim.SigningKeys.Contains(newID) {
		return fmt.Errorf("incoming principal key %q is already registered in account signing_keys", newID)
	}

	return nil
}

// resolvePQOperatorSigner resolves a post-quantum operator key that may sign
// the account.
func (p *ReIssueAccountParams) resolvePQOperatorSigner(ctx ActionCtx) error {
	signers, err := GetOperatorSigners(ctx)
	if err != nil {
		return err
	}
	p.SignerParams.SetRequirePostQuantum(true)
	if err := p.SignerParams.ResolveWithPriority(ctx, p.claim.Issuer); err != nil {
		return err
	}
	ok, err := ValidSigner(p.signerKP, signers)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("invalid operator signer")
	}
	if !p.signerKP.Algorithm().IsPostQuantum() {
		return fmt.Errorf("operator signing key must be post-quantum to sign rotated account (got %s)", p.signerKP.Algorithm().String())
	}
	return nil
}

func (p *ReIssueAccountParams) resolveOldKey(ks store.KeyStore, oldPrincipalID string) error {
	var err error
	if p.oldKeyPath != "" {
		p.oldAccKP, err = resolvePrivateKey(p.oldKeyPath, nkeys.PrefixByteAccount, ks)
		if err != nil {
			return fmt.Errorf("invalid --old-key: %w", err)
		}
	} else {
		p.oldAccKP, err = ks.GetKeyPair(oldPrincipalID)
		if err != nil || p.oldAccKP == nil {
			return fmt.Errorf("outgoing account principal private key %q not found in keystore; pass --old-key", oldPrincipalID)
		}
		if _, serr := p.oldAccKP.Seed(); serr != nil {
			return fmt.Errorf("outgoing account principal key %q does not contain a private seed; pass --old-key", oldPrincipalID)
		}
	}
	if !store.Match(oldPrincipalID, p.oldAccKP) {
		oid, _ := p.oldAccKP.ID()
		return fmt.Errorf("outgoing account key %q does not match active principal key %q", oid, oldPrincipalID)
	}
	return nil
}

// resolveNewKey resolves or generates the incoming post-quantum account principal key.
func (p *ReIssueAccountParams) resolveNewKey(ks store.KeyStore) error {
	var err error
	if p.newKeyPath != "" {
		p.newAccKP, err = resolvePrivateKey(p.newKeyPath, nkeys.PrefixByteAccount, ks)
		if err != nil {
			return fmt.Errorf("invalid --new-key: %w", err)
		}
		return nil
	}
	defaultAlg := nkeys.AlgMLDSA44
	if curAlg := nkeys.Algorithm(p.claim.PrincipalPublicKey()); curAlg.IsPostQuantum() {
		defaultAlg = curAlg
	}
	alg, err := parseSigningAlg(p.algStr, defaultAlg)
	if err != nil {
		return err
	}
	if !alg.IsPostQuantum() {
		return fmt.Errorf("--alg must specify a post-quantum algorithm (mldsa44, mldsa65, or mldsa87), got %q", p.algStr)
	}
	p.newAccKP, err = nkeys.CreatePair(nkeys.PrefixByteAccount, alg)
	if err != nil {
		return err
	}
	p.newKeyGen = true
	return nil
}

func (p *ReIssueAccountParams) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	s := ctx.StoreCtx().Store
	ks := ctx.StoreCtx().KeyStore
	defer p.oldAccKP.Wipe()
	defer p.newAccKP.Wipe()

	oldPrincipalID := p.claim.PrincipalID()
	oldPrincipalPub := p.claim.PrincipalPublicKey()
	newID, err := p.newAccKP.ID()
	if err != nil {
		return nil, err
	}
	newPub, err := p.newAccKP.PublicKey()
	if err != nil {
		return nil, err
	}

	nextAC := *p.claim
	if err := nextAC.SetPrincipal(newPub); err != nil {
		return nil, fmt.Errorf("failed to update account principal key: %w", err)
	}
	if p.convertToSigningKey && oldPrincipalPub != "" {
		nextAC.SigningKeys.Add(oldPrincipalPub)
	}
	outJWT, err := nextAC.Encode(p.signerKP)
	if err != nil {
		return nil, fmt.Errorf("failed to sign rotated account jwt: %w", err)
	}

	if err := p.storeNewKey(ks, r, newID); err != nil {
		return nil, err
	}
	if err := p.writeOutput(ctx, r, "account JWT", outJWT); err != nil {
		return nil, err
	}

	// Find the users that the outgoing principal key signed while the stored
	// account still lists that key. After the store, they do not verify.
	var stranded []string
	if !p.convertToSigningKey {
		stranded = usersByIssuer(s, nextAC.Name)[oldPrincipalID]
	}
	if err := s.StoreRaw([]byte(outJWT)); err != nil {
		return nil, fmt.Errorf("failed to store rotated account jwt: %w", err)
	}

	r.AddOK("rotated account %q (ID %s unchanged) principal key from %s to %s (%s)",
		nextAC.Name, nextAC.Subject, oldPrincipalID, newID, p.newAccKP.Algorithm().String())
	if p.convertToSigningKey {
		r.AddOK("retained outgoing principal key %q in signing_keys", oldPrincipalID)
		if !nkeys.Algorithm(oldPrincipalID).IsPostQuantum() {
			r.AddWarning("outgoing classical key %q was retained in signing_keys for transition; remove it via `nsc edit account %s --rm-sk %s` once users and activations migrate",
				oldPrincipalID, nextAC.Name, oldPrincipalID)
		}
	} else if len(stranded) > 0 {
		r.AddWarning("%d user(s) (%s) in account %q were signed by outgoing principal key %q and will fail authentication until re-issued; to accept them again add the outgoing principal key back as a signing key with `nsc edit account -n %s --sk %s` (or re-run with --convert-to-signing-key)",
			len(stranded), strings.Join(stranded, ", "), nextAC.Name, oldPrincipalID, nextAC.Name, oldPrincipalPub)
	}
	if p.op.SystemAccount == nextAC.Subject {
		r.AddWarning("system account %q principal key rotated; update `resolver_preload` in nats-server.conf with the new SYS JWT", nextAC.Name)
	}
	warnIfSigningWithRootKey(ctx, r, p.signerKP, "")

	return r, nil
}

func (p *ReIssueAccountParams) storeNewKey(ks store.KeyStore, r *store.Report, newID string) error {
	if _, err := ks.Store(p.newAccKP); err != nil {
		return fmt.Errorf("failed to store new account principal key: %w", err)
	}
	if p.newKeyGen {
		r.AddOK("generated and stored new account principal key %q (%s)", newID, p.newAccKP.Algorithm().String())
	}
	return nil
}

// writeOutput writes token to --output-file, if there is one.
func (p *ReIssueAccountParams) writeOutput(ctx ActionCtx, r *store.Report, what, token string) error {
	if p.outputFile == "" {
		return nil
	}
	if IsStdOut(p.outputFile) {
		_, err := fmt.Fprintln(ctx.CurrentCmd().OutOrStdout(), token)
		return err
	}
	if expOut, err := Expand(p.outputFile); err == nil {
		storeAccPath := ctx.StoreCtx().Store.Resolve(store.Accounts, p.claim.Name, store.JwtName(p.claim.Name))
		if filepath.Clean(expOut) == filepath.Clean(storeAccPath) {
			return fmt.Errorf("--output-file %q cannot overwrite the store's account JWT file", p.outputFile)
		}
	}
	if err := WriteFile(p.outputFile, []byte(token+"\n")); err != nil {
		return err
	}
	r.AddOK("wrote %s to %#q", what, AbbrevHomePaths(p.outputFile))
	return nil
}
