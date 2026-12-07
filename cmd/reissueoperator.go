// Copyright 2020-2020 The NATS Authors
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
	"fmt"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

func createReIssueOperatorCmd() *cobra.Command {
	var params reIssueOperator
	cmd := &cobra.Command{
		Use: "operator",
		Short: "Re-issues the operator with a new identity and re-signs affected accounts.\n" +
			"\tWhen `--private-key` flag is provided with an operator seed, the identity\n" +
			"\tspecified will be used for the operator and as the issuer for the accounts.\n" +
			"\tNote use of this command could create a disruption. Please backup your server\n" +
			"\tand nsc environment prior to use.",
		Example:      `nsc reissue operator`,
		Args:         MaxArgs(0),
		SilenceUsage: false,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := RunMaybeStorelessAction(cmd, args, &params); err != nil {
				return err
			}
			return nil
		},
	}
	cmd.Flags().BoolVarP(&params.turnIntoSigningKey, "convert-to-signing-key", "", false,
		"turn operator identity key into signing key (avoids account re-signing)")
	cmd.Flags().StringVarP(&params.name, "name", "n", "", "operator name")
	cmd.Flags().StringVar(&params.algStr, "alg", "", signingAlgUsage)
	return cmd
}

// removeCmd represents the resign command
var reIssue = &cobra.Command{
	Use:   "reissue",
	Short: "Re-issue objects with a new identity key",
}

func init() {
	GetRootCmd().AddCommand(reIssue)
	reIssue.AddCommand(createReIssueOperatorCmd())
}

type reIssueOperator struct {
	turnIntoSigningKey bool
	name               string
	algStr             string
}

func (p *reIssueOperator) PreInteractive(ctx ActionCtx) error {
	return nil
}

func (p *reIssueOperator) Load(ctx ActionCtx) error {
	return nil
}

func (p *reIssueOperator) PostInteractive(ctx ActionCtx) error {
	return nil
}

func (p *reIssueOperator) SetDefaults(ctx ActionCtx) error {
	return nil
}

func (p *reIssueOperator) Validate(ctx ActionCtx) error {
	s := ctx.StoreCtx().Store
	if p.name != "" {
		var err error
		s, err = GetStoreForOperator(p.name)
		if err != nil {
			return err
		}
	}
	if s.IsManaged() {
		return fmt.Errorf("resign is only supported in non managed stores")
	}
	op, err := s.ReadOperatorClaim()
	if err != nil {
		return err
	}
	if op.StrictSigningKeyUsage && !p.turnIntoSigningKey && len(op.SigningKeys) == 0 {
		return fmt.Errorf("resign of strict operator is only supported with signing keys present")
	}
	if p.algStr != "" {
		if _, err := parseSigningAlg(p.algStr, signingAlgFromKey(op.Subject)); err != nil {
			return err
		}
	}
	return nil
}

func (p *reIssueOperator) Run(ctx ActionCtx) (store.Status, error) {
	var err error
	r := store.NewDetailedReport(true)
	s := ctx.StoreCtx().Store
	if p.name != "" {
		if s, err = GetStoreForOperator(p.name); err != nil {
			r.AddError("failed to load operator %s: %v", p.name, err)
			return r, err
		}
	}
	op, err := s.ReadOperatorClaim()
	if err != nil {
		r.AddError("failed to obtain operator: %v", err)
		return r, err
	}

	// Load existing accounts before overwriting the operator JWT in the store,
	// so PQ accounts signed by the outgoing operator key verify cleanly.
	var accounts []string
	var accountClaims map[string]*jwt.AccountClaims
	if !p.turnIntoSigningKey {
		accounts, err = s.ListSubContainers(store.Accounts)
		if err != nil {
			r.AddError("failed to obtain accounts: %v", err)
			return r, err
		}
		accountClaims = make(map[string]*jwt.AccountClaims, len(accounts))
		for _, acName := range accounts {
			claim, aerr := s.ReadAccountClaim(acName)
			if aerr != nil {
				r.AddError("failed reading account %s: %v", acName, aerr)
				return r, aerr
			}
			accountClaims[acName] = claim
		}
	}

	var opKp nkeys.KeyPair
	if KeyPathFlag != "" {
		keyVal := KeyPathFlag
		if strings.HasPrefix(keyVal, "O") {
			keyVal, err = ctx.StoreCtx().KeyStore.GetSeed(keyVal)
			if err != nil {
				r.AddError("failed to find operator key: %v", err)
				return r, err
			}
		}
		if strings.HasPrefix(keyVal, "SO") {
			opKp, err = nkeys.FromSeed([]byte(keyVal))
			if err != nil {
				r.AddError("failed to load operator key from seed: %v", err)
				return r, err
			}
		} else {
			kp, kerr := store.ResolveKey(keyVal)
			if kerr != nil || kp == nil {
				err = fmt.Errorf("failed to resolve operator key from --private-key: %v", kerr)
				r.AddError("%v", err)
				return r, err
			}
			if _, serr := kp.Seed(); serr != nil || !store.KeyPairTypeOk(nkeys.PrefixByteOperator, kp) {
				err = fmt.Errorf("specified --private-key is not a valid operator seed")
				r.AddError("%v", err)
				return r, err
			}
			opKp = kp
		}
	}
	if opKp == nil {
		alg, err := parseSigningAlg(p.algStr, signingAlgFromKey(op.Subject))
		if err != nil {
			r.AddError("invalid algorithm: %v", err)
			return r, err
		}
		opKp, err = nkeys.CreatePairWithAlg(nkeys.PrefixByteOperator, alg)
		if err != nil {
			r.AddError("failed to generate new operator identity: %v", err)
			return r, err
		}
	}
	accountSigningKey := opKp
	if op.StrictSigningKeyUsage && !p.turnIntoSigningKey {
		sp := SignerParams{kind: []nkeys.PrefixByte{nkeys.PrefixByteOperator}}
		err = sp.Resolve(ctx)
		if err != nil || sp.signerKP == nil {
			r.AddError("failed to obtain signing key: %v", err)
			return r, err
		}
		accountSigningKey = sp.signerKP
	}
	oldID := op.Subject
	// Preflight check before storing the new operator key or JWT: ensure every
	// affected account can actually be re-signed by accountSigningKey so PQ
	// accounts are never stranded by rotating to a classical Ed25519 operator.
	if !p.turnIntoSigningKey {
		for _, acName := range accounts {
			claim := accountClaims[acName]
			if claim == nil || claim.Issuer != oldID {
				continue
			}
			if nkeys.Algorithm(claim.Subject).IsPostQuantum() && !accountSigningKey.Algorithm().IsPostQuantum() {
				err = fmt.Errorf("cannot re-sign post-quantum account %q with classical operator key (%s)", acName, accountSigningKey.Algorithm().String())
				r.AddError("%v", err)
				return r, err
			}
		}
	}
	opPub, err := opKp.PublicKey()
	if err != nil {
		r.AddError("failed to obtain public key from new identity: %v", err)
		return r, err
	}
	opID, err := opKp.ID()
	if err != nil {
		r.AddError("failed to obtain ID from new identity: %v", err)
		return r, err
	}
	oldFullPub := op.SubjectPublicKey()
	if oldFullPub == "" {
		oldFullPub = oldID
	}
	if p.turnIntoSigningKey {
		op.SigningKeys.Add(oldFullPub)
	}
	op.Subject = opID
	if opKp.Algorithm().IsPostQuantum() {
		op.PublicKey = opPub
	} else {
		op.PublicKey = ""
	}
	opJWT, err := op.Encode(opKp)
	if err != nil {
		r.AddError("failed to encode new operator jwt: %v", err)
		return r, err
	}
	if _, err := ctx.StoreCtx().KeyStore.Store(opKp); err != nil {
		r.AddError("failed to store new operator identity: %v", err)
		return r, err
	}
	if err := s.StoreRaw([]byte(opJWT)); err != nil {
		r.AddError("failed to store new operator jwt: %v", err)
		return r, err
	}
	r.AddOK("operator %q successfully changed identity to: %s", op.Name, opID)
	if p.turnIntoSigningKey {
		r.AddOK("old operator key %q turned into signing key", oldID)
		return r, nil
	}
	for _, acName := range accounts {
		claim := accountClaims[acName]
		if claim == nil {
			continue
		}
		if claim.Issuer != oldID {
			r.AddOK("account %q already signed properly", acName)
			continue
		}
		if accJWT, err := claim.Encode(accountSigningKey); err != nil {
			r.AddError("account %q error during encoding: %v", acName, err)
		} else if err := s.StoreRaw([]byte(accJWT)); err != nil {
			r.AddError("failed to store new account jwt for account %q: %v", acName, err)
		}
		r.AddOK("account %q re-signed", acName)
	}
	return r, nil
}
