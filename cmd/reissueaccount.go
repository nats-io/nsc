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
		Short: "Rotate an account's principal key to a new post-quantum key while keeping its account ID immutable",
		Long: `Rotates an account's active principal key to a new post-quantum ML-DSA key while
preserving the account's immutable canonical ID (sub), JetStream storage, imports/exports,
and operator system_account reference.

The command does one of three things:

In a non-managed store, it updates the account principal key via SetPrincipal and signs
the updated AccountClaims with the operator.

In a managed store, the operator key is not available. The command writes an account
rotation request to --output-file and keeps the new key. Send the request to the
operator. The outgoing principal key signs the request, which proves that the owner of
the account wants the change. The request expires after --expires.

In a non-managed store with --request, the operator applies a rotation request from the
owner of an account. Then the owner gets the updated account with "nsc pull", or with
"nsc import account --overwrite" if the operator sends the JWT.

If the outgoing principal key is lost, use --force. The owner then signs the request
with the new key, which proves only that the owner has the new key. The operator must
identify the sender by other means and must also use --force to accept that request.`,
		Example: `nsc reissue account -n A --alg mldsa44
nsc reissue account -n A --alg mldsa44 --keep-previous-signing-key
nsc reissue account -n A -o A-rotation.jwt --expires 1h
nsc reissue account -n A --request A-rotation.jwt`,
		Args:         cobra.MaximumNArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}

	cmd.Flags().StringVarP(&params.AccountContextParams.Name, "name", "n", "", "account to reissue")
	cmd.Flags().StringVarP(&params.accountFlag, "account", "a", "", "account to reissue")
	cmd.Flags().StringVar(&params.algStr, "alg", "", "post-quantum key algorithm (mldsa44, mldsa65, mldsa87)")
	cmd.Flags().BoolVar(&params.keepPreviousSigningKey, "keep-previous-signing-key", false, "retain outgoing principal key in signing_keys during transition (forbidden under strict signing key mode)")
	cmd.Flags().StringVar(&params.newKeyPath, "new-key", "", "optional seed or path to seed for the incoming post-quantum account principal key")
	cmd.Flags().StringVar(&params.oldKeyPath, "old-key", "", "optional seed or path to seed for the outgoing account principal key")
	cmd.Flags().StringVarP(&params.outputFile, "output-file", "o", "", "write the reissued Account JWT, or in a managed store the rotation request, to file ('--' for stdout)")
	cmd.Flags().StringVar(&params.requestFile, "request", "", "apply the account rotation request in this file (operator, non-managed store)")
	cmd.Flags().StringVar(&params.expires, "expires", "1h", "lifetime of the rotation request that a managed store writes (e.g. 15m, 1h, 1d)")
	cmd.Flags().BoolVar(&params.force, "force", false, "rotate without proof from the outgoing principal key, for a lost key: write a request signed by the new key, or accept such a request")

	return cmd
}

func init() {
	reIssue.AddCommand(createReIssueAccountCmd())
}

type ReIssueAccountParams struct {
	AccountContextParams
	SignerParams
	accountFlag            string
	algStr                 string
	keepPreviousSigningKey bool
	newKeyPath             string
	oldKeyPath             string
	outputFile             string
	requestFile            string
	expires                string
	force                  bool

	op         *jwt.OperatorClaims
	claim      *jwt.AccountClaims
	oldAccKP   nkeys.KeyPair
	newAccKP   nkeys.KeyPair
	newKeyGen  bool
	requestExp int64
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
	managed := s.IsManaged()

	if !nkeys.Algorithm(p.op.Subject).IsPostQuantum() {
		return fmt.Errorf("account principal rotation requires a post-quantum operator; run `nsc reissue operator --alg mldsa44 --convert-to-signing-key` first")
	}

	switch {
	case managed && p.requestFile != "":
		return errors.New("a managed store cannot apply a rotation request; send the request to the operator")
	case managed && p.outputFile == "":
		return errors.New("managed stores require --output-file to write the account rotation request")
	case managed && p.keepPreviousSigningKey:
		return errors.New("--keep-previous-signing-key is for the operator, when it applies the rotation request")
	case !managed && ctx.CurrentCmd().Flags().Changed("expires"):
		return errors.New("--expires sets the lifetime of a rotation request, which only a managed store writes")
	case p.requestFile != "" && (p.newKeyPath != "" || p.oldKeyPath != "" || p.algStr != ""):
		return errors.New("--request cannot be combined with --new-key, --old-key or --alg")
	case p.force && p.oldKeyPath != "":
		return errors.New("--force is for a lost outgoing key and cannot be combined with --old-key")
	}

	if p.keepPreviousSigningKey && (p.op.StrictSigningKeyUsage || p.claim.StrictSigningKeyUsage) {
		return errors.New("--keep-previous-signing-key is not allowed when strict signing key usage is enabled")
	}

	// Resolve operator signer in non-managed stores. When -K is omitted, prefer
	// an authorized post-quantum operator key so accounts still signed by a
	// retained classical O_old automatically upgrade to a PQ operator signer.
	if !managed {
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
	}

	oldPrincipalID := p.claim.PrincipalID()
	if oldPrincipalID == "" {
		return errors.New("stored account has no valid principal key")
	}

	var err error
	if p.requestFile != "" {
		if err = p.loadRequest(); err != nil {
			return err
		}
	} else {
		// The outgoing account principal private key authorizes the rotation.
		// With --force the key is lost and there is no such proof.
		if !p.force {
			if err = p.resolveOldKey(ks, oldPrincipalID); err != nil {
				return err
			}
		}
		if err = p.resolveNewKey(ks); err != nil {
			return err
		}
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

	if managed {
		p.requestExp, err = ParseExpiry(p.expires)
		if err != nil {
			return fmt.Errorf("invalid --expires %q: %w", p.expires, err)
		}
		if p.requestExp <= time.Now().UTC().Unix() {
			return fmt.Errorf("--expires %q must resolve to a bounded future timestamp", p.expires)
		}
	}

	return nil
}

// loadRequest reads the rotation request of an account owner and takes the
// new principal key from it.
func (p *ReIssueAccountParams) loadRequest() error {
	d, err := Read(p.requestFile)
	if err != nil {
		return err
	}
	newPub, byPrincipal, err := verifyRotationRequest(string(d), p.claim, time.Now())
	if err != nil {
		return err
	}
	if !byPrincipal && !p.force {
		return fmt.Errorf("the principal key %q of account %q did not sign the rotation request, so the request does not prove who sent it; identify the sender by other means, then use --force to accept the request",
			p.claim.PrincipalID(), p.claim.Name)
	}
	// the request proved the outgoing key, so no proof is missing
	p.force = !byPrincipal
	p.newAccKP, err = nkeys.FromPublicKey(newPub)
	return err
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
			return fmt.Errorf("outgoing account principal private key %q not found in keystore; pass --old-key, or --force if the key is lost", oldPrincipalID)
		}
		if _, serr := p.oldAccKP.Seed(); serr != nil {
			return fmt.Errorf("outgoing account principal key %q does not contain a private seed; pass --old-key, or --force if the key is lost", oldPrincipalID)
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
	p.newAccKP, err = nkeys.CreatePairWithAlg(nkeys.PrefixByteAccount, alg)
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
	if p.oldAccKP != nil {
		defer p.oldAccKP.Wipe()
	}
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

	if s.IsManaged() {
		return p.writeRequest(ctx, r, newID, newPub)
	}

	nextAC := *p.claim
	if err := nextAC.SetPrincipal(newPub); err != nil {
		return nil, fmt.Errorf("failed to update account principal key: %w", err)
	}
	if p.keepPreviousSigningKey && oldPrincipalPub != "" {
		nextAC.SigningKeys.Add(oldPrincipalPub)
	}
	outJWT, err := nextAC.Encode(p.signerKP)
	if err != nil {
		return nil, fmt.Errorf("failed to sign rotated account jwt: %w", err)
	}

	// a rotation request holds only the public key of the new principal
	if p.requestFile == "" {
		if err := p.storeNewKey(ks, r, newID); err != nil {
			return nil, err
		}
	}
	if err := p.writeOutput(ctx, r, "account JWT", outJWT); err != nil {
		return nil, err
	}

	// Find the users that the outgoing principal key signed while the stored
	// account still lists that key. After the store, they do not verify.
	var stranded []string
	if !p.keepPreviousSigningKey {
		stranded = usersByIssuer(s, nextAC.Name)[oldPrincipalID]
	}
	if err := s.StoreRaw([]byte(outJWT)); err != nil {
		return nil, fmt.Errorf("failed to store rotated account jwt: %w", err)
	}

	r.AddOK("rotated account %q (ID %s unchanged) principal key from %s to %s (%s)",
		nextAC.Name, nextAC.Subject, oldPrincipalID, newID, p.newAccKP.Algorithm().String())
	if p.force {
		r.AddWarning("rotated account %q without proof from the outgoing principal key %q (--force)", nextAC.Name, oldPrincipalID)
	}
	if p.keepPreviousSigningKey {
		r.AddOK("retained outgoing principal key %q in signing_keys", oldPrincipalID)
		if !nkeys.Algorithm(oldPrincipalID).IsPostQuantum() {
			r.AddWarning("outgoing classical key %q was retained in signing_keys for transition; remove it via `nsc edit account %s --rm-sk %s` once users and activations migrate",
				oldPrincipalID, nextAC.Name, oldPrincipalID)
		}
	} else if len(stranded) > 0 {
		r.AddWarning("%d user(s) (%s) in account %q were signed by outgoing principal key %q and will fail authentication until re-issued; to accept them again add the outgoing principal key back as a signing key with `nsc edit account -n %s --sk %s` (or re-run with --keep-previous-signing-key)",
			len(stranded), strings.Join(stranded, ", "), nextAC.Name, oldPrincipalID, nextAC.Name, oldPrincipalPub)
	}
	if p.op.SystemAccount == nextAC.Subject {
		r.AddWarning("system account %q principal key rotated; update `resolver_preload` in nats-server.conf with the new SYS JWT", nextAC.Name)
	}
	warnIfSigningWithRootKey(ctx, r, p.signerKP, "")

	return r, nil
}

// writeRequest writes the rotation request of a managed store. The account in
// the store does not change until the operator applies the request.
func (p *ReIssueAccountParams) writeRequest(ctx ActionCtx, r *store.Report, newID, newPub string) (store.Status, error) {
	signer := p.oldAccKP
	if p.force {
		signer = p.newAccKP
	}
	request, err := encodeRotationRequest(p.claim, newPub, p.requestExp, signer)
	if err != nil {
		return nil, fmt.Errorf("failed to encode account rotation request: %w", err)
	}
	if err := p.storeNewKey(ctx.StoreCtx().KeyStore, r, newID); err != nil {
		return nil, err
	}
	if err := p.writeOutput(ctx, r, "account rotation request", request); err != nil {
		return nil, err
	}
	r.AddOK("the request to rotate account %q to principal key %s expires at %s; send it to the operator",
		p.claim.Name, newID, time.Unix(p.requestExp, 0).UTC().Format(time.RFC3339))
	r.AddOK("after the operator applies the request, get the updated account with `nsc pull`, or with `nsc import account --overwrite` if the operator sends you the JWT")
	if p.force {
		r.AddWarning("the outgoing principal key %q did not sign the request (--force); the operator must identify you by other means before it accepts the request", p.claim.PrincipalID())
	}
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
