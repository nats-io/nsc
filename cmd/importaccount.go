// Copyright 2018-2026 The NATS Authors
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
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

func createImportAccountCmd() *cobra.Command {
	var params ImportAccount
	cmd := &cobra.Command{
		Use:          "account --file <account-jwt>",
		Short:        "Imports an account from a jwt file and re-signs with operator if needed",
		Example:      `nsc import account --file <account-jwt>`,
		Args:         MaxArgs(0),
		SilenceUsage: false,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := RunMaybeStorelessAction(cmd, args, &params); err != nil {
				return err
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&params.skip, "skip", "", false, "skip validation issues, they can be edited out prior to push")
	cmd.Flags().BoolVarP(&params.overwrite, "overwrite", "", false, "overwrite existing account")
	cmd.Flags().StringVarP(&params.file, "file", "j", "", "account or rotation jwt to import")
	cmd.Flags().BoolVarP(&params.force, "force", "", false, "import account signed by different operator")
	cmd.Flags().StringVar(&params.issuerKey, "issuer-key", "", "full public key or seed of the foreign post-quantum operator to verify the imported account JWT")
	return cmd
}

func init() {
	importCmd.AddCommand(createImportAccountCmd())
}

type fileImport struct {
	file      string
	skip      bool
	overwrite bool
	force     bool
	content   []byte
}

func (p *fileImport) PreInteractive(ctx ActionCtx) (err error) {
	return nil
}

func (p *fileImport) PostInteractive(ctx ActionCtx) (err error) {
	return nil
}

func (p *fileImport) Load(ctx ActionCtx) (err error) {
	p.content, err = Read(p.file)
	if err != nil {
		return err
	}
	s, err := jwt.ParseDecoratedJWT(p.content)
	if err != nil {
		return err
	}
	p.content = []byte(strings.TrimSpace(s))
	return nil
}

func (p *fileImport) Validate(xtx ActionCtx, fileEndings ...string) error {
	fp, err := Expand(p.file)
	if err != nil {
		return err
	}
	fi, err := os.Stat(fp)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		return fmt.Errorf("%#q is a directory", p.file)
	}
	for _, ending := range fileEndings {
		if strings.HasSuffix(p.file, ending) {
			return nil
		}
	}
	return fmt.Errorf("expected these file endings: %v", fileEndings)
}

type ImportAccount struct {
	SignerParams
	fileImport
	issuerKey string
}

func (p *ImportAccount) SetDefaults(ctx ActionCtx) error {
	p.SignerParams.SetDefaults(nkeys.PrefixByteOperator, true, ctx)
	return nil
}

func (p *ImportAccount) Validate(ctx ActionCtx) error {
	if err := p.fileImport.Validate(ctx, ".jwt"); err != nil {
		return err
	}
	if !ctx.StoreCtx().Store.IsManaged() {
		// Prefer a PQ operator signer automatically when importing a PQ account
		// under a PQ operator that still retains classical O_old.
		if ac, ok := store.UnverifiedClaims[*jwt.AccountClaims](string(p.content)); ok && accountHasPQKeys(ac) {
			p.SignerParams.SetRequirePostQuantum(true)
		}
		if err := p.SignerParams.Resolve(ctx); err != nil {
			return err
		}
		signers, err := GetOperatorSigners(ctx)
		if err != nil {
			return err
		}
		ok, err := ValidSigner(p.SignerParams.signerKP, signers)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("invalid account signer")
		}
	}
	return nil
}

func findAccountBySubject(s *store.Store, subject string) (string, *jwt.AccountClaims, error) {
	accounts, err := s.ListSubContainers(store.Accounts)
	if err != nil {
		return "", nil, err
	}
	for _, name := range accounts {
		raw, err := s.ReadRawAccountClaim(name)
		if err != nil {
			continue
		}
		// Check raw subject unverified so an unreadable/rotated account cannot silently hide a subject match.
		uac, ok := store.UnverifiedClaims[*jwt.AccountClaims](string(raw))
		if !ok || uac.Subject != subject {
			continue
		}
		ac, err := s.DecodeAccountClaims(string(raw))
		if err != nil {
			return name, nil, fmt.Errorf("existing account %q (%s) could not be verified: %w", name, subject, err)
		}
		return name, ac, nil
	}
	return "", nil, nil
}

func (p *ImportAccount) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	s := ctx.StoreCtx().Store
	theJWT := p.content

	var claim *jwt.AccountClaims
	var err error
	if p.issuerKey != "" {
		kp, kerr := store.ResolveKey(p.issuerKey)
		if (kerr != nil || kp == nil) && (store.IsPublicKey(nkeys.PrefixByteOperator, p.issuerKey) || store.IsKeyID(nkeys.PrefixByteOperator, p.issuerKey)) {
			if kkp, err2 := ctx.StoreCtx().KeyStore.GetKeyPair(p.issuerKey); err2 == nil && kkp != nil {
				kp = kkp
				kerr = nil
			}
		}
		if kerr != nil {
			r.AddError("failed to resolve --issuer-key: %v", kerr)
			return r, fmt.Errorf("failed to resolve --issuer-key: %w", kerr)
		}
		if kp == nil {
			err := fmt.Errorf("failed to resolve --issuer-key %s", redactKeyArg(p.issuerKey))
			r.AddError("%v", err)
			return r, err
		}
		if !store.KeyPairTypeOk(nkeys.PrefixByteOperator, kp) {
			err := errors.New("--issuer-key must be a valid operator key")
			r.AddError("%v", err)
			return r, err
		}
		pub, perr := kp.PublicKey()
		if perr != nil {
			r.AddError("failed to extract public key from --issuer-key: %v", perr)
			return r, perr
		}
		decoded, derr := jwt.DecodeWithKey(strings.TrimSpace(string(theJWT)), pub)
		if derr != nil {
			err = derr
		} else if ac, ok := decoded.(*jwt.AccountClaims); !ok {
			err = errors.New("not account claim")
		} else {
			claim = ac
		}
	} else {
		claim, err = s.DecodeAccountClaims(string(theJWT))
	}
	if err != nil {
		if errors.Is(err, jwt.ErrIssuerKeyRequired) {
			err = fmt.Errorf("%w (supply --issuer-key with the foreign operator's full public key to verify before re-signing)", err)
		}
		r.AddError("failed to decode %#q: %v", p.file, err)
		return r, err
	}
	if validateAndReport(claim, p.skip, r) {
		return r, nil
	}

	// Look up existing account by BOTH Name (name collision) and immutable Subject
	// (preventing downgrade/overwrite bypass via a renamed display name).
	var existingAccount *jwt.AccountClaims
	if s.HasAccount(claim.Name) {
		if !p.overwrite {
			r.AddError("account already exists, overwrite with --overwrite")
			return r, nil
		}
		old, err := s.ReadAccountClaim(claim.Name)
		if err != nil {
			r.AddError("existing Account not found: %v", err)
			return r, nil
		}
		if old.Subject != claim.Subject {
			r.AddError("existing Account has a name collision only and does not reference the same entity "+
				"(Subject is %s and differs from %s). This problem needs to be resolved manually.",
				old.Subject, claim.Subject)
			return r, nil
		}
		existingAccount = old
	}
	existingNameBySubj, existingBySubj, err := findAccountBySubject(s, claim.Subject)
	if err != nil {
		r.AddError("failed checking existing account %q: %v", claim.Subject, err)
		return r, nil
	}
	if existingBySubj != nil {
		if existingNameBySubj != claim.Name {
			r.AddError("account with subject %s already exists under name %q; refusing duplicate display name %q",
				claim.Subject, existingNameBySubj, claim.Name)
			return r, nil
		}
		if existingAccount == nil {
			existingAccount = existingBySubj
		}
	}

	op, err := s.ReadOperatorClaim()
	if err != nil {
		r.AddError("failed to read operator claim: %v", err)
		return r, err
	}
	sameOperator := nkeys.IsValidOperatorID(claim.Issuer) && op.DidSign(claim)

	if existingAccount != nil {
		// Never allow an account-signed draft (even with --force) to change the principal key:
		// principal key changes must be signed by the operator (or run via `nsc reissue account`).
		if !sameOperator && !nkeys.IsValidOperatorID(claim.Issuer) && claim.PrincipalID() != existingAccount.PrincipalID() {
			r.AddError("changing account %q principal key must be signed by the operator (use `nsc reissue account`)", claim.Name)
			return r, nil
		}
		// Prevent overwriting with an older operator-signed revision.
		if sameOperator && claim.IssuedAt < existingAccount.IssuedAt {
			r.AddError("imported account %q (iat %d) is older than stored revision (iat %d)",
				claim.Name, claim.IssuedAt, existingAccount.IssuedAt)
			return r, nil
		}
	}

	// Verify whether an account-signed draft is authorized by the current principal:
	// - Brand new account: strictly IsSelfSigned() (ID(PublicKey) == Subject).
	// - Existing account (including rotated accounts where ID(PublicKey) != Subject):
	//   must verify directly against existingAccount.PrincipalPublicKey() with unchanged principal.
	authorizedAccountDraft := false
	if !sameOperator && nkeys.IsValidAccountID(claim.Issuer) {
		if existingAccount == nil {
			authorizedAccountDraft = claim.IsSelfSigned()
		} else if claim.IsSignedByPrincipal() && claim.PrincipalID() == existingAccount.PrincipalID() {
			if _, verr := jwt.DecodeWithKey(strings.TrimSpace(string(theJWT)), existingAccount.PrincipalPublicKey()); verr == nil {
				authorizedAccountDraft = true
			}
		}
	}

	resigned := false
	if s.IsManaged() {
		if claim.IsSelfSigned() || claim.IsSignedByPrincipal() {
			r.AddError("only a non managed store can import a self signed account")
			return r, nil
		}
	} else if authorizedAccountDraft || (!sameOperator && p.force && nkeys.IsValidOperatorID(claim.Issuer)) {
		if ajwt, err := claim.Encode(p.signerKP); err != nil {
			r.AddError("error during encoding of account jwt: %v", err)
			return r, nil
		} else {
			theJWT = []byte(ajwt)
			sameOperator = true
			resigned = true
		}
	} else if !sameOperator && claim.IsSignedByPrincipal() {
		r.AddError("account JWT with decoupled principal key must be signed by the operator")
		return r, nil
	}
	if !sameOperator {
		r.AddError("can only import account signed by same operator. Possibly update your operator")
		return r, nil
	}
	sub, err := s.StoreClaim(theJWT)
	if sub != nil {
		r.Add(sub)
	}
	if err != nil {
		r.AddError("error when storing account: %v", err)
	}
	if r.HasNoErrors() {
		r.AddOK("account %s was successfully imported", claim.Name)
		if resigned {
			warnIfSigningWithRootKey(ctx, r, p.signerKP, "")
		}
	} else {
		r.AddError("account %s was not imported", claim.Name)
	}
	return r, nil
}
