// Copyright 2018-2019 The NATS Authors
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
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/nats-io/jwt/v2"
)

type NKeyConfigBuilder struct {
	operatorClaim       *jwt.OperatorClaims
	pendingAccounts     []string
	pendingUsers        []string
	accounts            accounts
	accountToName       map[string]string
	accountClaims       map[string]*jwt.AccountClaims
	userClaims          map[string][]*jwt.UserClaims
	srcToPrivateImports map[string][]jwt.Import
}

func NewNKeyConfigBuilder() *NKeyConfigBuilder {
	cb := NKeyConfigBuilder{}
	cb.accounts.Accounts = make(map[string]account)
	cb.accountToName = make(map[string]string)
	cb.accountClaims = make(map[string]*jwt.AccountClaims)
	cb.userClaims = make(map[string][]*jwt.UserClaims)
	cb.srcToPrivateImports = make(map[string][]jwt.Import)
	return &cb
}

func (cb *NKeyConfigBuilder) SetOutputDir(fp string) error {
	return errors.New("nkey configurations don't support directory output")
}

func (cb *NKeyConfigBuilder) SetSystemAccount(id string) error {
	return errors.New("nkey configurations don't support system account")
}

func (cb *NKeyConfigBuilder) resolveAccountIssuerKey(issuerID string) (string, bool) {
	for _, ac := range cb.accountClaims {
		if pub, ok := ac.ResolveKey(issuerID); ok {
			return pub, true
		}
	}
	return "", false
}

func (cb *NKeyConfigBuilder) verifyAndAddAccountToken(token string) error {
	ut, err := jwt.ParseUnverified(token)
	if err != nil {
		return err
	}
	var c jwt.Claims
	if cb.operatorClaim != nil {
		if pub, ok := cb.operatorClaim.ResolveKey(ut.Issuer()); ok {
			c, err = ut.VerifyWithKey(pub)
		} else {
			c, err = ut.Verify(nil)
		}
	} else {
		c, err = ut.Verify(nil)
	}
	if err != nil {
		return err
	}
	cb.AddClaim(c.(*jwt.AccountClaims))
	return nil
}

func (cb *NKeyConfigBuilder) verifyAndAddUserToken(token string) error {
	ut, err := jwt.ParseUnverified(token)
	if err != nil {
		return err
	}
	var c jwt.Claims
	if pub, ok := cb.resolveAccountIssuerKey(ut.Issuer()); ok {
		c, err = ut.VerifyWithKey(pub)
	} else {
		c, err = ut.Verify(nil)
	}
	if err != nil {
		return err
	}
	cb.AddClaim(c.(*jwt.UserClaims))
	return nil
}

func (cb *NKeyConfigBuilder) Add(rawClaim []byte) error {
	token := strings.TrimSpace(string(rawClaim))
	ut, err := jwt.ParseUnverified(token)
	if err != nil {
		return err
	}
	switch ut.Type() {
	case jwt.OperatorClaim:
		c, err := ut.Verify(nil)
		if err != nil {
			return err
		}
		cb.operatorClaim = c.(*jwt.OperatorClaims)
		if len(cb.pendingAccounts) > 0 {
			pending := cb.pendingAccounts
			cb.pendingAccounts = nil
			for _, tok := range pending {
				if err := cb.verifyAndAddAccountToken(tok); err != nil {
					return err
				}
			}
		}
		if len(cb.pendingUsers) > 0 {
			pending := cb.pendingUsers
			cb.pendingUsers = nil
			for _, tok := range pending {
				if err := cb.verifyAndAddUserToken(tok); err != nil {
					return err
				}
			}
		}
	case jwt.AccountClaim:
		if err := cb.verifyAndAddAccountToken(token); err != nil {
			if cb.operatorClaim == nil && errors.Is(err, jwt.ErrIssuerKeyRequired) {
				cb.pendingAccounts = append(cb.pendingAccounts, token)
				return nil
			}
			return err
		}
	case jwt.UserClaim:
		if err := cb.verifyAndAddUserToken(token); err != nil {
			if len(cb.pendingAccounts) > 0 && errors.Is(err, jwt.ErrIssuerKeyRequired) {
				cb.pendingUsers = append(cb.pendingUsers, token)
				return nil
			}
			return err
		}
	}
	return nil
}

func (cb *NKeyConfigBuilder) AddClaim(c jwt.Claims) {
	ac, ok := c.(*jwt.AccountClaims)
	if ok {
		cb.addAccountClaim(ac)
		return
	}
	uc, ok := c.(*jwt.UserClaims)
	if ok {
		cb.addUserClaim(uc)
		return
	}
}

func (cb *NKeyConfigBuilder) addAccountClaim(ac *jwt.AccountClaims) {
	cb.accountClaims[ac.Subject] = ac
	cb.accountToName[ac.Subject] = ac.Name
	for _, pred := range ac.Predecessors {
		if pred.Account != "" {
			if _, exists := cb.accountToName[pred.Account]; !exists {
				cb.accountToName[pred.Account] = ac.Name
			}
		}
	}
	for _, i := range ac.Imports {
		if i.Token != "" {
			imps := cb.srcToPrivateImports[i.Account]
			if imps == nil {
				imps = make([]jwt.Import, 0)
			}
			imps = append(imps, *i)
			cb.srcToPrivateImports[i.Account] = imps
		}
	}
}

func (cb *NKeyConfigBuilder) addUserClaim(uc *jwt.UserClaims) {
	apk := uc.Issuer
	if uc.IssuerAccount != "" {
		apk = uc.IssuerAccount
	}
	users := cb.userClaims[apk]
	if users == nil {
		users = []*jwt.UserClaims{}
	}
	users = append(users, uc)
	cb.userClaims[apk] = users
}

func (cb *NKeyConfigBuilder) Generate() ([]byte, error) {
	if err := cb.parse(); err != nil {
		return nil, err
	}
	return cb.serialize()
}

func (cb *NKeyConfigBuilder) parse() error {
	if len(cb.pendingAccounts) > 0 || len(cb.pendingUsers) > 0 {
		return fmt.Errorf("%w: operator JWT must be added to verify post-quantum account claims", jwt.ErrIssuerKeyRequired)
	}
	for _, ac := range cb.accountClaims {
		var a account
		users := append([]*jwt.UserClaims(nil), cb.userClaims[ac.Subject]...)
		for _, pred := range ac.Predecessors {
			if pred.Account != "" {
				users = append(users, cb.userClaims[pred.Account]...)
			}
		}
		for _, uc := range users {
			nkey := uc.SubjectPublicKey()
			if nkey == "" {
				nkey = uc.Subject
			}
			a.Users = append(a.Users, user{Nkey: nkey})
		}

		for _, exports := range ac.Exports {
			var e export
			if exports.IsStream() {
				e.Stream = exports.Subject
			} else {
				e.Service = exports.Subject
			}

			if exports.TokenReq {
				if e.Accounts == nil {
					accts := make([]string, 0)
					e.Accounts = &accts
				}

				a := *e.Accounts
				imprts := cb.srcToPrivateImports[ac.Subject]
				for _, imprt := range imprts {
					if imprt.Type == exports.Type && imprt.Subject.IsContainedIn(exports.Subject) {
						var act *jwt.ActivationClaims
						ut, err := jwt.ParseUnverified(imprt.Token)
						if err != nil {
							return err
						}
						var verified jwt.Claims
						if pub, ok := cb.resolveAccountIssuerKey(ut.Issuer()); ok {
							verified, err = ut.VerifyWithKey(pub)
						} else {
							verified, err = ut.Verify(nil)
						}
						if err != nil {
							return err
						}
						var ok bool
						if act, ok = verified.(*jwt.ActivationClaims); !ok {
							return errors.New("not activation claim")
						}
						an := cb.accountToName[act.Subject]
						a = append(a, an)
					}

				}
				e.Accounts = &a
			}
			a.Exports = append(a.Exports, e)
		}

		for _, x := range ac.Imports {
			var e imprt
			var src source
			src.Subject = x.Subject
			src.Account = cb.accountToName[x.Account]
			if src.Account == "" {
				return fmt.Errorf("unable to resolve account %q in import under current operator", x.Account)
			}
			if x.IsStream() {
				e.Stream = &src
				if x.LocalSubject != "" {
					e.LocalSubject = x.LocalSubject
				} else if x.GetTo() != "" {
					e.Prefix = jwt.Subject(x.GetTo())
				}
			} else {
				e.Service = &src
				if x.LocalSubject != "" {
					e.LocalSubject = x.LocalSubject
				} else if x.GetTo() != "" {
					e.To = jwt.Subject(x.GetTo())
				}
			}
			a.Imports = append(a.Imports, e)
		}

		cb.accounts.Accounts[ac.Name] = a
	}
	return nil
}

func (cb *NKeyConfigBuilder) serialize() ([]byte, error) {
	return []byte(cb.accounts.String()), nil
}

type accounts struct {
	Accounts map[string]account `json:"accounts,omitempty"`
}

func (a *accounts) String() string {
	var buf bytes.Buffer
	buf.WriteString("accounts: {\n")
	for k, v := range a.Accounts {
		buf.WriteString(fmt.Sprintf("  %s: {\n", k))
		buf.WriteString(v.String())
		buf.WriteString("  }\n")
	}
	buf.WriteString("}\n")
	return buf.String()
}

type account struct {
	Users   []user   `json:"users,omitempty"`
	Exports []export `json:"exports,omitempty"`
	Imports []imprt  `json:"imports,omitempty"`
}

func (a *account) String() string {
	var buf bytes.Buffer

	if len(a.Users) > 0 {
		buf.WriteString("    users: [\n")
		for _, u := range a.Users {
			buf.WriteString(fmt.Sprintf("      %s\n", u.String()))
		}
		buf.WriteString("    ]\n")
	}

	if a.Exports != nil {
		buf.WriteString("    exports: [\n")
		for _, e := range a.Exports {
			buf.WriteString(fmt.Sprintf("      %s\n", e.String()))
		}
		buf.WriteString("    ]\n")
	}
	if len(a.Imports) > 0 {
		buf.WriteString("    imports: [\n")
		for _, i := range a.Imports {
			buf.WriteString(fmt.Sprintf("      %s\n", i.String()))
		}
		buf.WriteString("    ]\n")
	}
	return buf.String()
}

type user struct {
	Nkey string `json:"nkey,omitempty"`
}

func (u *user) String() string {
	return fmt.Sprintf("{ nkey: %s }", u.Nkey)
}

type export struct {
	Stream   jwt.Subject `json:"stream,omitempty"`
	Service  jwt.Subject `json:"service,omitempty"`
	Accounts *[]string   `json:"accounts,omitempty"`
}

func (ex *export) String() string {
	var buf bytes.Buffer
	buf.WriteString("{ ")
	if ex.Stream != "" {
		buf.WriteString("stream: ")
		buf.WriteString(string(ex.Stream))
	} else {
		buf.WriteString("service: ")
		buf.WriteString(string(ex.Service))
	}
	if ex.Accounts != nil {
		buf.WriteString(", accounts: [")
		buf.WriteString(strings.Join(*ex.Accounts, ","))
		buf.WriteString("]")
	}
	buf.WriteString(" }")
	return buf.String()
}

type source struct {
	Account string      `json:"account,omitempty"`
	Subject jwt.Subject `json:"subject,omitempty"`
}

func (s *source) String() string {
	return fmt.Sprintf("{ account: %s, subject: %s }", s.Account, string(s.Subject))
}

type imprt struct {
	Stream       *source             `json:"stream,omitempty"`
	Service      *source             `json:"service,omitempty"`
	Prefix       jwt.Subject         `json:"prefix,omitempty"`
	To           jwt.Subject         `json:"to,omitempty"`
	LocalSubject jwt.RenamingSubject `json:"local_subject,omitempty"`
}

func (im *imprt) String() string {
	var buf bytes.Buffer
	buf.WriteString("{ ")
	if im.Service != nil {
		buf.WriteString("service: ")
		buf.WriteString(im.Service.String())
		if im.To != "" {
			buf.WriteString(", to: ")
			buf.WriteString(string(im.To))
		} else if im.LocalSubject != "" {
			buf.WriteString(", to: ")
			buf.WriteString(string(im.LocalSubject))
		}
	} else {
		buf.WriteString("stream: ")
		buf.WriteString(im.Stream.String())
		if im.Prefix != "" {
			buf.WriteString(", prefix: ")
			buf.WriteString(string(im.Prefix))
		} else if im.LocalSubject != "" {
			buf.WriteString(", to: ")
			buf.WriteString(string(im.LocalSubject))
		}
	}
	buf.WriteString("}")

	return buf.String()
}
