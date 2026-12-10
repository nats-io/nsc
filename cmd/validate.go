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
	// issuerKeys maps an issuer ID to its full public key. It holds the keys of
	// the accounts in the file and the keys that the store resolved. A scan of
	// all accounts for each token is quadratic.
	issuerKeys := map[string]string{}
	addIssuerKey := func(id, pub string) {
		if _, ok := issuerKeys[id]; !ok && id != "" && pub != "" {
			issuerKeys[id] = pub
		}
	}
	resolveKey := func(issuerID string) (string, bool) {
		for _, oc := range operators {
			if pub, ok := oc.ResolveKey(issuerID); ok {
				return pub, true
			}
		}
		if pub, ok := issuerKeys[issuerID]; ok {
			return pub, true
		}
		if ctx != nil && ctx.StoreCtx() != nil && ctx.StoreCtx().Store != nil {
			if pub, ok := ctx.StoreCtx().Store.ResolveIssuerKey(issuerID, ""); ok {
				addIssuerKey(issuerID, pub)
				return pub, true
			}
		}
		return "", false
	}
	decodeToken := func(tok string) (jwt.Claims, error) {
		ut, err := jwt.ParseUnverified(tok)
		if err != nil {
			return nil, err
		}
		return store.VerifyToken(ut, resolveKey)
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
	oc, err := s.ReadOperatorClaim()
	opSigUnverified := false
	if errors.Is(err, jwt.ErrIssuerKeyRequired) {
		if raw, rerr := s.ReadRawOperatorClaim(); rerr == nil {
			if oc, opSigUnverified = store.UnverifiedClaims[*jwt.OperatorClaims](string(raw)); opSigUnverified {
				err = nil
			}
		}
	}
	if err != nil {
		return err
	}
	p.operator = p.validateJWT(oc)
	if opSigUnverified {
		if p.operator == nil {
			p.operator = &jwt.ValidationResults{}
		}
		p.operator.AddError("operator JWT signature could not be verified: issuer public key not found")
	}
	if !oc.DidSign(oc) {
		if p.operator == nil {
			p.operator = &jwt.ValidationResults{}
		}
		p.operator.AddError("operator is not issued by operator or operator signing key")
	}

	p.accounts, err = p.getSelectedAccounts()
	if err != nil {
		return err
	}

	for _, v := range p.accounts {
		ac, err := s.ReadAccountClaim(v)
		accSigUnverified := false
		if err != nil {
			if store.IsNotExist(err) {
				continue
			}
			if errors.Is(err, jwt.ErrIssuerKeyRequired) {
				if raw, rerr := s.ReadRawAccountClaim(v); rerr == nil {
					if ac, accSigUnverified = store.UnverifiedClaims[*jwt.AccountClaims](string(raw)); accSigUnverified {
						err = nil
					}
				}
			}
			if err != nil {
				return err
			}
		}
		aci := p.validateJWT(ac)
		if aci != nil {
			p.accountValidations[v] = aci
		}
		if accSigUnverified {
			if p.accountValidations[v] == nil {
				p.accountValidations[v] = &jwt.ValidationResults{}
			}
			p.accountValidations[v].AddError("account JWT signature could not be verified: issuer public key not found")
		}
		if oc.SystemAccount == ac.Subject {
			if ac.Limits.IsJSEnabled() {
				if p.accountValidations[v] == nil {
					p.accountValidations[v] = &jwt.ValidationResults{}
				}
				p.accountValidations[v].AddError("JetStream should not be enabled for system account")
			}
		}
		if !oc.DidSign(ac) {
			if p.accountValidations[v] == nil {
				p.accountValidations[v] = &jwt.ValidationResults{}
			}
			p.accountValidations[v].AddError("Account is not issued by operator or operator signing keys")
		}
		users, err := s.ListEntries(store.Accounts, v, store.Users)
		if err != nil {
			return err
		}
		for _, u := range users {
			uc, err := s.ReadUserClaim(v, u)
			usrSigUnverified := false
			if errors.Is(err, jwt.ErrIssuerKeyRequired) {
				if raw, rerr := s.ReadRawUserClaim(v, u); rerr == nil {
					if uc, usrSigUnverified = store.UnverifiedClaims[*jwt.UserClaims](string(raw)); usrSigUnverified {
						err = nil
					}
				}
			}
			if err != nil {
				return err
			}
			if uvr := p.validateJWT(uc); uvr != nil {
				for _, vi := range uvr.Issues {
					if p.accountValidations[v] == nil {
						p.accountValidations[v] = &jwt.ValidationResults{}
					}
					vi.Description = fmt.Sprintf("user %q: %s", u, vi.Description)
					p.accountValidations[v].Add(vi)
				}
			}
			if usrSigUnverified {
				if p.accountValidations[v] == nil {
					p.accountValidations[v] = &jwt.ValidationResults{}
				}
				p.accountValidations[v].AddError("user %q JWT signature could not be verified: issuer public key not found", u)
			}
			isRootIssuer := (uc.Issuer == ac.Subject || uc.Issuer == ac.PrincipalID()) && !ac.SigningKeys.Contains(uc.Issuer)
			if isRootIssuer && (oc.StrictSigningKeyUsage || ac.StrictSigningKeyUsage) {
				if p.accountValidations[v] == nil {
					p.accountValidations[v] = &jwt.ValidationResults{}
				}
				if oc.StrictSigningKeyUsage {
					p.accountValidations[v].AddError("user %q is issued by account key but operator is in strict mode", u)
				} else {
					p.accountValidations[v].AddError("user %q is issued by account key but account is in strict mode", u)
				}
			} else if !ac.DidSignWithStrict(uc, oc.StrictSigningKeyUsage) {
				if p.accountValidations[v] == nil {
					p.accountValidations[v] = &jwt.ValidationResults{}
				}
				p.accountValidations[v].AddError("user %q is not issued by account or account signing keys", u)
			}
		}
	}

	return nil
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
