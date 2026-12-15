// Copyright 2018-2024 The NATS Authors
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
	"sort"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/xlab/tablewriter"

	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

func createValidateCommand() *cobra.Command {
	var params ValidateCmdParams
	var cmd = &cobra.Command{
		Short:   "Validate an operator, account(s), and users",
		Example: "validate",
		Use: `validate (current operator/current account/account users)
validate -a <accountName> (current operator/<accountName>/account users)
validate -A (current operator/all accounts/all users)
validate -f <file>`,
		Args: MaxArgs(0),
		RunE: func(cmd *cobra.Command, args []string) error {
			cmd.SilenceUsage = false
			if err := RunAction(cmd, args, &params); err != nil {
				// this error was not during the sync operation return as it is
				return err
			}
			cmd.Println(params.render(fmt.Sprintf("Operator %q", GetConfig().Operator), params.operator))
			sort.Strings(params.accounts)
			for _, v := range params.accounts {
				cmd.Println(params.render(fmt.Sprintf("Account %q", v), params.accountValidations[v]))
			}

			if params.foundErrors() {
				cmd.SilenceUsage = true
				return errors.New("validation found errors")
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&params.allAccounts, "all-accounts", "A", false, "validate all accounts under the current operator (exclusive of -a and -f)")
	cmd.Flags().StringVarP(&params.file, "file", "f", "", "validate all jwt (separated by newline) in the provided file (exclusive of -a and -A)")
	params.AccountContextParams.BindFlags(cmd)
	return cmd
}

func init() {
	GetRootCmd().AddCommand(createValidateCommand())
}

type ValidateCmdParams struct {
	AccountContextParams
	allAccounts        bool
	file               string
	operator           *jwt.ValidationResults
	accounts           []string
	accountValidations map[string]*jwt.ValidationResults
}

func (p *ValidateCmdParams) SetDefaults(ctx ActionCtx) error {
	p.accountValidations = make(map[string]*jwt.ValidationResults)
	if p.allAccounts && p.Name != "" {
		return errors.New("specify only one of --account or --all-accounts")
	}
	if p.file != "" {
		if p.allAccounts || p.Name != "" {
			return errors.New("specify only one of --account or --all-accounts or --file")
		}
	} else {
		// if they specified an account name, this will validate it
		if err := p.AccountContextParams.SetDefaults(ctx); err != nil {
			return err
		}
	}

	return nil
}

func (p *ValidateCmdParams) PreInteractive(ctx ActionCtx) error {
	var err error
	if !p.allAccounts && p.file == "" {
		if err = p.AccountContextParams.Edit(ctx); err != nil {
			return err
		}
	}
	return err
}

func (p *ValidateCmdParams) Load(ctx ActionCtx) error {
	if !p.allAccounts && p.Name != "" {
		if err := p.AccountContextParams.Validate(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (p *ValidateCmdParams) PostInteractive(ctx ActionCtx) error {
	return nil
}

func (p *ValidateCmdParams) validateJWT(claim jwt.Claims) *jwt.ValidationResults {
	var vr jwt.ValidationResults
	claim.Validate(&vr)
	if vr.IsEmpty() {
		return nil
	}
	return &vr
}

func (p *ValidateCmdParams) Validate(ctx ActionCtx) error {
	if p.file != "" {
		return p.validateFile(ctx)
	}
	return p.validate(ctx)
}

func (p *ValidateCmdParams) validateFile(ctx ActionCtx) error {
	f, err := os.ReadFile(p.file)
	if err != nil {
		return err
	}
	type entry struct {
		issue jwt.ValidationIssue
		cnt   int
	}
	summary := map[string]*entry{}
	rawLines := strings.Split(string(f), "\n")
	var tokens []string
	for _, l := range rawLines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		// cut off what is a result of pack
		if i := strings.Index(l, "|"); i != -1 {
			l = l[i+1:]
		}
		tokens = append(tokens, l)
	}
	var operators []*jwt.OperatorClaims
	var accounts []*jwt.AccountClaims
	// First collect any operator claims from the file so account/user tokens in the same file can verify.
	for _, tok := range tokens {
		if oc, err := jwt.DecodeOperatorClaims(tok); err == nil {
			operators = append(operators, oc)
		}
	}
	// issuerKeys maps an issuer ID to its full public key, for the accounts in the file.
	issuerKeys := map[string]string{}
	addIssuerKey := func(id, pub string) {
		if _, ok := issuerKeys[id]; !ok && id != "" && pub != "" {
			issuerKeys[id] = pub
		}
	}
	decodeToken := func(tok string) (jwt.Claims, error) {
		ut, err := jwt.ParseUnverified(tok)
		if err != nil {
			return nil, err
		}
		return store.VerifyToken(ut, func(issuerID string) (string, bool) {
			for _, oc := range operators {
				if pub, ok := oc.ResolveKey(issuerID); ok {
					return pub, true
				}
			}
			if pub, ok := issuerKeys[issuerID]; ok {
				return pub, true
			}
			if ctx == nil || ctx.StoreCtx() == nil || ctx.StoreCtx().Store == nil {
				return "", false
			}
			return ctx.StoreCtx().Store.IssuerResolver(ut, "")(issuerID)
		})
	}
	// Pre-collect account claims so user tokens appearing earlier in the file can also resolve.
	for _, tok := range tokens {
		if c, err := decodeToken(tok); err == nil {
			if ac, ok := c.(*jwt.AccountClaims); ok {
				accounts = append(accounts, ac)
				addIssuerKey(ac.PrincipalID(), ac.PrincipalPublicKey())
				for k := range ac.SigningKeys {
					addIssuerKey(store.CanonicalKeyID(k), k)
				}
			}
		}
	}
	for _, l := range tokens {
		c, err := decodeToken(l)
		if err != nil {
			return fmt.Errorf("claim decoding error: '%v' claim: '%v'", err, l)
		}
		subj := c.Claims().Subject
		vr := jwt.ValidationResults{}
		c.Validate(&vr)
		switch cl := c.(type) {
		case *jwt.OperatorClaims:
			if msg := operatorSignerWarning(cl); msg != "" {
				vr.AddWarning("%s", msg)
			}
		case *jwt.AccountClaims:
			for _, oc := range operators {
				if _, ok := oc.ResolveKey(cl.Issuer); ok && !oc.DidSign(cl) {
					vr.AddError("account %q is not issued by an authorized operator key", cl.Name)
				}
			}
		case *jwt.UserClaims:
			accID := cl.IssuerAccount
			if accID == "" {
				accID = cl.Issuer
			}
			opStrict := false
			for _, oc := range operators {
				if oc.StrictSigningKeyUsage {
					opStrict = true
					break
				}
			}
			for _, ac := range accounts {
				if ac.Subject == accID {
					if !ac.DidSignWithStrict(cl, opStrict) {
						vr.AddError("user %q is not issued by an authorized account signing key", cl.Name)
					}
					break
				}
			}
		}
		if _, ok := p.accountValidations[subj]; !ok {
			p.accountValidations[subj] = &jwt.ValidationResults{}
			p.accounts = append(p.accounts, subj)
		}
		for _, vi := range vr.Issues {
			p.accountValidations[subj].Add(vi)
			if val, ok := summary[vi.Description]; !ok {
				summary[vi.Description] = &entry{*vi, 1}
			} else {
				val.cnt++
			}
		}
	}
	if len(p.accounts) > 1 {
		summaryAcc := "summary of all accounts"
		p.accounts = append(p.accounts, summaryAcc)
		vr := &jwt.ValidationResults{}
		p.accountValidations[summaryAcc] = vr
		for _, v := range summary {
			iss := v.issue
			iss.Description = fmt.Sprintf("%s (%d occurrences)", iss.Description, v.cnt)
			vr.Add(&iss)
		}
	}
	return nil
}

func (p *ValidateCmdParams) validate(ctx ActionCtx) error {
	var err error
	s := ctx.StoreCtx().Store
	raw, err := s.ReadRawOperatorClaim()
	if err != nil {
		return err
	}
	oc, ot, err := store.ParseAs[*jwt.OperatorClaims](string(raw), "operator")
	if err != nil {
		return err
	}
	p.operator = p.validateJWT(oc)
	if msg := verifyStoredJWT(ot, oc.ResolveKey, "", ""); msg != "" {
		if p.operator == nil {
			p.operator = &jwt.ValidationResults{}
		}
		p.operator.AddError("operator JWT %s", msg)
	}
	if !oc.DidSign(oc) {
		if p.operator == nil {
			p.operator = &jwt.ValidationResults{}
		}
		p.operator.AddError("operator is not issued by operator or operator signing key")
	} else if msg := operatorSignerWarning(oc); msg != "" {
		if p.operator == nil {
			p.operator = &jwt.ValidationResults{}
		}
		p.operator.AddWarning("%s", msg)
	}

	p.accounts, err = p.getSelectedAccounts()
	if err != nil {
		return err
	}

	for _, v := range p.accounts {
		raw, err := s.ReadRawAccountClaim(v)
		if err != nil {
			if store.IsNotExist(err) {
				continue
			}
			return err
		}
		ac, at, err := store.ParseAs[*jwt.AccountClaims](string(raw), "account")
		if err != nil {
			return err
		}
		aci := p.validateJWT(ac)
		if aci != nil {
			p.accountValidations[v] = aci
		}
		if msg := verifyStoredJWT(at, store.AccountJWTResolver(oc, ac), "", ""); msg != "" {
			p.addAccountError(v, "account JWT %s", msg)
		}
		if oc.SystemAccount == ac.Subject && ac.Limits.IsJSEnabled() {
			p.addAccountError(v, "JetStream should not be enabled for system account")
		}
		if !oc.DidSign(ac) {
			p.addAccountError(v, "Account is not issued by operator or operator signing keys")
		}
		users, err := s.ListEntries(store.Accounts, v, store.Users)
		if err != nil {
			return err
		}
		userIDs := make(map[string]bool, len(users))
		for _, u := range users {
			raw, err := s.ReadRawUserClaim(v, u)
			if err != nil {
				return err
			}
			uc, ut, err := store.ParseAs[*jwt.UserClaims](string(raw), "user")
			if err != nil {
				return err
			}
			userIDs[store.CanonicalKeyID(uc.Subject)] = true
			if uvr := p.validateJWT(uc); uvr != nil {
				for _, vi := range uvr.Issues {
					if p.accountValidations[v] == nil {
						p.accountValidations[v] = &jwt.ValidationResults{}
					}
					vi.Description = fmt.Sprintf("user %q: %s", u, vi.Description)
					p.accountValidations[v].Add(vi)
				}
			}
			if msg := verifyStoredJWT(ut, ac.ResolveKey, ac.Subject, v); msg != "" {
				p.addAccountError(v, "user %q JWT %s", u, msg)
			}
			isRootIssuer := (uc.Issuer == ac.Subject || uc.Issuer == ac.PrincipalID()) && !ac.SigningKeys.Contains(uc.Issuer)
			if isRootIssuer && oc.StrictSigningKeyUsage {
				p.addAccountError(v, "user %q is issued by account key but operator is in strict mode", u)
			} else if isRootIssuer && ac.StrictSigningKeyUsage {
				p.addAccountError(v, "user %q is issued by account key but account is in strict mode", u)
			} else if !ac.DidSignWithStrict(uc, oc.StrictSigningKeyUsage) {
				p.addAccountError(v, "user %q is not issued by account or account signing keys", u)
			}
		}
		// an auth callout user with no user here may be managed outside nsc,
		// or be stale (the user was reissued or deleted)
		for _, k := range ac.Authorization.AuthUsers {
			if !userIDs[store.CanonicalKeyID(k)] {
				p.addAccountWarning(v, "auth callout user %q is not a user of the account in this store: if the user was reissued or deleted, update the account with `nsc edit authcallout -a %s --auth-user <new key> --rm-auth-user %s`", k, v, k)
			}
		}
	}

	return nil
}

// addAccountError records an issue for account.
func (p *ValidateCmdParams) addAccountError(account, format string, args ...any) {
	if p.accountValidations[account] == nil {
		p.accountValidations[account] = &jwt.ValidationResults{}
	}
	p.accountValidations[account].AddError(format, args...)
}

// addAccountWarning records a non-blocking issue for account.
func (p *ValidateCmdParams) addAccountWarning(account, format string, args ...any) {
	if p.accountValidations[account] == nil {
		p.accountValidations[account] = &jwt.ValidationResults{}
	}
	p.accountValidations[account].AddWarning(format, args...)
}

func (p *ValidateCmdParams) getSelectedAccounts() ([]string, error) {
	if p.allAccounts {
		a, err := GetConfig().ListAccounts()
		if err != nil {
			return nil, err
		}
		return a, nil
	} else if p.Name != "" {
		return []string{p.AccountContextParams.Name}, nil
	}
	return nil, nil
}

func (p *ValidateCmdParams) Run(ctx ActionCtx) (store.Status, error) {
	return nil, nil
}

func (p *ValidateCmdParams) foundErrors() bool {
	var reports []*jwt.ValidationResults
	if p.operator != nil {
		reports = append(reports, p.operator)
	}
	for _, v := range p.accounts {
		vr := p.accountValidations[v]
		if vr != nil {
			reports = append(reports, vr)
		}
	}
	for _, r := range reports {
		for _, ri := range r.Issues {
			if ri.Blocking || ri.TimeCheck {
				return true
			}
		}
	}
	return false
}

func (p *ValidateCmdParams) render(name string, issues *jwt.ValidationResults) string {
	table := tablewriter.CreateTable()
	table.AddTitle(name)
	if issues != nil {
		table.AddHeaders("#", " ", "Description")
		for i, v := range issues.Issues {
			fatal := ""
			if v.Blocking || v.TimeCheck {
				fatal = "!"
			}
			table.AddRow(i+1, fatal, v.Description)
		}
	} else {
		table.AddRow("No issues found")
	}
	return table.Render()
}

// operatorSignerWarning describes an operator JWT that isn't signed by the
// operator identity key, or returns "". nsc, nats-server and jwt accept an
// operator JWT signed by a signing key that it lists itself, so a copy of the
// operator JWT that adds a signing key and is signed by it is also accepted.
func operatorSignerWarning(oc *jwt.OperatorClaims) string {
	if oc == nil || oc.Issuer == oc.Subject {
		return ""
	}
	return fmt.Sprintf("operator %q is signed by %q, not by the operator identity key %q - edit the operator with its identity key to sign it again", oc.Name, oc.Issuer, oc.Subject)
}

// verifyStoredJWT verifies the signature of a JWT in the store with resolve,
// the keys of its parent, the way nats-server does. A user must also name
// accountID, the account in whose directory accountName it is. It returns a
// description of the problem, or "" if the JWT verifies.
func verifyStoredJWT(ut *jwt.UnverifiedToken, resolve jwt.KeyResolver, accountID, accountName string) string {
	isUser := ut.Type() == jwt.UserClaim
	if isUser {
		if id := store.IssuingAccountID(ut); id != accountID {
			return fmt.Sprintf("is issued by account %q, not by account %q (%s)", id, accountName, accountID)
		}
	}
	if _, err := store.VerifyToken(ut, resolve); err != nil {
		if !errors.Is(err, jwt.ErrIssuerKeyRequired) {
			return fmt.Sprintf("signature could not be verified: %v", err)
		}
		if isUser {
			return fmt.Sprintf("signature could not be verified: issuer public key not found - %s is not a key of account %q", ut.Issuer(), accountName)
		}
		return "signature could not be verified: issuer public key not found"
	}
	return ""
}
