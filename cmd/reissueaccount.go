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
	"maps"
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

func (p *ReIssueAccountParams) Validate(ctx ActionCtx) (err error) {
	s := ctx.StoreCtx().Store
	ks := ctx.StoreCtx().KeyStore
	// Run wipes the keys; when Validate fails, Run doesn't
	defer func() {
		if err != nil {
			wipeKeys(p.oldAccKP, p.newAccKP)
		}
	}()

	if s.IsManaged() {
		return fmt.Errorf("a managed store does not hold the operator key: ask the operator to change the identity of account %q with `nsc csr create-id-change-request -a %s`", p.claim.Name, p.claim.Name)
	}
	if err := requirePQOperator(p.op); err != nil {
		return err
	}
	if p.convertToSigningKey && (p.op.StrictSigningKeyUsage || p.claim.StrictSigningKeyUsage) {
		return errors.New("--convert-to-signing-key is not allowed when strict signing key usage is enabled")
	}
	if p.outputFile != "" && !IsStdOut(p.outputFile) {
		if expOut, err := Expand(p.outputFile); err == nil {
			storeAccPath := s.Resolve(store.Accounts, p.claim.Name, store.JwtName(p.claim.Name))
			if filepath.Clean(expOut) == filepath.Clean(storeAccPath) {
				return fmt.Errorf("--output-file %q cannot overwrite the store's account JWT file", p.outputFile)
			}
		}
	}

	// resolve the operator signer. when -K is omitted, prefer an authorized
	// post-quantum operator key so accounts still signed by a retained
	// classical O_old automatically upgrade to a PQ operator signer.
	if err := resolvePQOperatorSigner(ctx, &p.SignerParams, p.claim.Issuer); err != nil {
		return err
	}

	oldPrincipalID := p.claim.PrincipalID()
	if oldPrincipalID == "" {
		return errors.New("stored account has no valid principal key")
	}

	// the outgoing account principal private key authorizes the rotation
	if p.oldAccKP, err = resolveCurrentAccountKey(ks, p.claim, "--old-key", p.oldKeyPath); err != nil {
		return err
	}
	defaultAlg := nkeys.AlgMLDSA44
	if curAlg := nkeys.Algorithm(p.claim.PrincipalPublicKey()); curAlg.IsPostQuantum() {
		defaultAlg = curAlg
	}
	if p.newAccKP, p.newKeyGen, err = resolveNewAccountKey(ks, "--new-key", p.newKeyPath, p.algStr, defaultAlg); err != nil {
		return err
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

// requirePQOperator refuses an operator that is not post-quantum: only one can
// sign an account whose identity changes to a post-quantum key.
func requirePQOperator(op *jwt.OperatorClaims) error {
	if !nkeys.Algorithm(op.Subject).IsPostQuantum() {
		return errors.New("account principal rotation requires a post-quantum operator; run `nsc reissue operator --alg mldsa44 --convert-to-signing-key` first")
	}
	return nil
}

// resolvePQOperatorSigner resolves into sp a post-quantum operator key that
// may sign an account. issuer is the key that signed the account, preferred
// when it qualifies.
func resolvePQOperatorSigner(ctx ActionCtx, sp *SignerParams, issuer string) error {
	signers, err := GetOperatorSigners(ctx)
	if err != nil {
		return err
	}
	sp.SetRequirePostQuantum(true)
	if err := sp.ResolveWithPriority(ctx, issuer); err != nil {
		return err
	}
	ok, err := ValidSigner(sp.signerKP, signers)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("invalid operator signer")
	}
	if !sp.signerKP.Algorithm().IsPostQuantum() {
		return fmt.Errorf("operator signing key must be post-quantum to sign rotated account (got %s)", sp.signerKP.Algorithm().String())
	}
	return nil
}

// resolveCurrentAccountKey returns the seed of the current identity key of
// account ac: from val, given with flag, or when val is empty from the keystore.
func resolveCurrentAccountKey(ks store.KeyStore, ac *jwt.AccountClaims, flag, val string) (nkeys.KeyPair, error) {
	id := ac.PrincipalID()
	if val == "" {
		// GetKeyPair checks that the seed is the key of id
		kp, err := ks.GetKeyPair(id)
		if err != nil || kp == nil {
			return nil, fmt.Errorf("the seed of the current identity key %q of account %q is not in the keystore; pass it with %s", id, ac.Name, flag)
		}
		return kp, nil
	}
	kp, err := resolvePrivateKey(val, nkeys.PrefixByteAccount, ks)
	if err != nil {
		return nil, fmt.Errorf("invalid %s: %w", flag, err)
	}
	if !store.Match(id, kp) {
		kid, _ := kp.ID()
		kp.Wipe()
		return nil, fmt.Errorf("%s key %q is not the current identity key %q of account %q", flag, kid, id, ac.Name)
	}
	return kp, nil
}

// resolveNewAccountKey returns a new post-quantum account key: the seed val,
// given with flag, or when val is empty a key generated with the algorithm
// algStr (defaultAlg when empty). generated reports which.
func resolveNewAccountKey(ks store.KeyStore, flag, val, algStr string, defaultAlg nkeys.Alg) (kp nkeys.KeyPair, generated bool, err error) {
	if val == "" {
		alg, err := parseSigningAlg(algStr, defaultAlg)
		if err != nil {
			return nil, false, err
		}
		if !alg.IsPostQuantum() {
			return nil, false, fmt.Errorf("--alg must be a post-quantum algorithm (mldsa44, mldsa65, or mldsa87), got %q", algStr)
		}
		kp, err = nkeys.CreatePair(nkeys.PrefixByteAccount, alg)
		return kp, err == nil, err
	}
	kp, err = resolvePrivateKey(val, nkeys.PrefixByteAccount, ks)
	if err != nil {
		return nil, false, fmt.Errorf("invalid %s: %w", flag, err)
	}
	if !kp.Algorithm().IsPostQuantum() {
		kp.Wipe()
		return nil, false, fmt.Errorf("%s must be a post-quantum key (got %s)", flag, kp.Algorithm().String())
	}
	return kp, false, nil
}

// wipeKeys wipes the keys that are set.
func wipeKeys(kps ...nkeys.KeyPair) {
	for _, kp := range kps {
		if kp != nil {
			kp.Wipe()
		}
	}
}

// rotateAccountPrincipal returns a copy of ac with the principal key newPub,
// the old principal key kept as a signing key when keepOld, and addSKs added
// as signing keys. ac is not changed.
func rotateAccountPrincipal(ac *jwt.AccountClaims, newPub string, keepOld bool, addSKs ...string) (*jwt.AccountClaims, error) {
	next := *ac
	next.SigningKeys = maps.Clone(ac.SigningKeys)
	if next.SigningKeys == nil {
		next.SigningKeys = jwt.SigningKeys{}
	}
	oldPub := ac.PrincipalPublicKey()
	if err := next.SetPrincipal(newPub); err != nil {
		return nil, fmt.Errorf("failed to update account principal key: %w", err)
	}
	if keepOld && oldPub != "" {
		next.SigningKeys.Add(oldPub)
	}
	next.SigningKeys.Add(addSKs...)
	return &next, nil
}

// signAccount signs next with signer, and refuses the result if it doesn't
// validate.
func signAccount(signer nkeys.KeyPair, next *jwt.AccountClaims) (string, error) {
	token, err := next.Encode(signer)
	if err != nil {
		return "", fmt.Errorf("failed to sign the reissued account: %w", err)
	}
	// encode set the issuer: validate the account as it was signed
	vr := jwt.CreateValidationResults()
	next.Validate(vr)
	if errs := vr.Errors(); len(errs) > 0 {
		return "", fmt.Errorf("the reissued account is not valid: %w", errors.Join(errs...))
	}
	return token, nil
}

// warnReissuedAccount adds the warnings that follow a stored account whose
// identity changed.
func warnReissuedAccount(ctx ActionCtx, r *store.Report, op *jwt.OperatorClaims, ac *jwt.AccountClaims, signer nkeys.KeyPair) {
	if op.SystemAccount == ac.Subject {
		r.AddWarning("system account %q principal key rotated; update `resolver_preload` in nats-server.conf with the new SYS JWT", ac.Name)
	}
	warnIfSigningWithRootKey(ctx, r, signer, "")
}

func (p *ReIssueAccountParams) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	s := ctx.StoreCtx().Store
	ks := ctx.StoreCtx().KeyStore
	defer wipeKeys(p.oldAccKP, p.newAccKP)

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

	nextAC, err := rotateAccountPrincipal(p.claim, newPub, p.convertToSigningKey)
	if err != nil {
		return nil, err
	}
	outJWT, err := signAccount(p.signerKP, nextAC)
	if err != nil {
		return nil, err
	}

	if _, err := ks.Store(p.newAccKP); err != nil {
		return nil, fmt.Errorf("failed to store new account principal key: %w", err)
	}
	if p.newKeyGen {
		r.AddOK("generated and stored new account principal key %q (%s)", newID, p.newAccKP.Algorithm().String())
	}
	if err := writeOutput(ctx, r, p.outputFile, "account JWT", outJWT); err != nil {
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
	warnReissuedAccount(ctx, r, p.op, nextAC, p.signerKP)

	return r, nil
}

// writeOutput writes token to path ('--' for stdout), if there is one.
func writeOutput(ctx ActionCtx, r *store.Report, path, what, token string) error {
	if path == "" {
		return nil
	}
	if IsStdOut(path) {
		_, err := fmt.Fprintln(ctx.CurrentCmd().OutOrStdout(), token)
		return err
	}
	if err := WriteFile(path, []byte(token+"\n")); err != nil {
		return err
	}
	r.AddOK("wrote %s to %#q", what, AbbrevHomePaths(path))
	return nil
}
