// Copyright 2018 The NATS Authors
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

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"

	"github.com/spf13/cobra"
)

type AccountContextParams struct {
	Name string
}

func (p *AccountContextParams) BindFlags(cmd *cobra.Command) {
	cmd.Flags().StringVarP(&p.Name, "account", "a", "", "account name")
}

func (p *AccountContextParams) SetDefaults(ctx ActionCtx) error {
	config := GetConfig()
	if p.Name != "" {
		// if the name is a public account key or canonical ID, resolve it to the account name
		if store.IsPublicKey(nkeys.PrefixByteAccount, p.Name) {
			resolved, err := p.resolveAccountByKey(ctx, p.Name)
			if err != nil {
				return err
			}
			p.Name = resolved
		}
		// if specified, sync the context
		err := config.SetAccountTemp(p.Name)
		if err != nil {
			return err
		}
		ctx.StoreCtx().Account.Name = p.Name
	} else {
		if config.Account != "" {
			ctx.StoreCtx().Account.Name = config.Account
			p.Name = config.Account
		}
	}
	if p.Name != "" {
		return p.setAccount(ctx, p.Name)
	}

	return nil
}

func (p *AccountContextParams) Edit(ctx ActionCtx) error {
	var err error
	name, err := PickAccount(ctx.StoreCtx(), p.Name)
	if err != nil {
		return err
	}
	return p.setAccount(ctx, name)
}

func (p *AccountContextParams) Validate(ctx ActionCtx) error {
	// default account was not found by get context, so we either we have none or many
	if p.Name == "" {
		ctx.CurrentCmd().SilenceUsage = false
		return errors.New("an account is required")
	}
	return nil
}

func (p *AccountContextParams) resolveAccountByKey(ctx ActionCtx, key string) (string, error) {
	s := ctx.StoreCtx().Store
	accounts, err := s.ListSubContainers(store.Accounts)
	if err != nil {
		return "", err
	}
	target := store.CanonicalKeyID(key)
	for _, name := range accounts {
		ac, err := s.ReadAccountClaim(name)
		if err != nil {
			continue
		}
		if ac.HasAccountID(target) {
			return name, nil
		}
	}
	return "", fmt.Errorf("no account found with public key %s", key)
}

func (p *AccountContextParams) setAccount(ctx ActionCtx, name string) error {
	ac, err := ctx.StoreCtx().Store.ReadAccountClaim(name)
	if err != nil && errors.Is(err, jwt.ErrIssuerKeyRequired) {
		if raw, rerr := ctx.StoreCtx().Store.ReadRawAccountClaim(name); rerr == nil {
			if ut, perr := jwt.ParseUnverified(strings.TrimSpace(string(raw))); perr == nil {
				if uac, ok := ut.UnverifiedClaims().(*jwt.AccountClaims); ok {
					ac = uac
					err = nil
				}
			}
		}
	}
	if err != nil && !store.IsNotExist(err) {
		return err
	}
	p.Name = name
	if ac != nil {
		ctx.StoreCtx().Account.PublicKey = ac.Subject
	}
	return nil
}
