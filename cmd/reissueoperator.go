// Copyright 2020-2026 The NATS Authors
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

func createReIssueOperatorCmd() *cobra.Command {
	var params reIssueOperator
	cmd := &cobra.Command{
		Use: "operator",
		Short: "Re-issues the operator with a new identity and re-signs affected accounts.\n" +
			"\tWhen `--private-key` flag is provided with an operator seed, the identity\n" +
			"\tspecified will be used for the operator and as the issuer for the accounts.\n" +
			"\tNote use of this command could create a disruption. Please backup your server\n" +
			"\tand nsc environment prior to use.",
		Example:      `nsc reissue operator --alg mldsa44 --convert-to-signing-key`,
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
	cmd.Flags().StringVar(&params.oldKeyPath, "old-key", "", "optional seed or path to seed for the outgoing operator root key")
	cmd.Flags().StringVarP(&params.outputFile, "output-file", "o", "", "write reissued Operator JWT to file ('--' for stdout)")
	cmd.Flags().BoolVar(&params.force, "force", false, "re-issue without requiring the outgoing operator root key in the keystore")
	return cmd
}

// reIssue represents the reissue command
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
	oldKeyPath         string
	outputFile         string
	force              bool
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

func redactKeyArg(val string) string {
	trimmed := strings.TrimSpace(val)
	if strings.HasPrefix(trimmed, "S") {
		return "<redacted seed>"
	}
	return val
}

func resolvePrivateKey(val string, expected nkeys.PrefixByte, ks store.KeyStore) (nkeys.KeyPair, error) {
	label := redactKeyArg(val)
	var kp nkeys.KeyPair
	var err error
	if store.IsPublicKey(expected, val) {
		// a public key or key id names a seed in the keystore
		kp, err = ks.GetKeyPair(val)
		if err == nil && kp == nil {
			err = errors.New("its seed is not in the keystore")
		}
	} else {
		kp, err = store.ResolveKey(val)
	}
	if err != nil {
		return nil, fmt.Errorf("unable to resolve %s key %s: %w", expected.String(), label, err)
	}
	if kp == nil {
		return nil, fmt.Errorf("unable to resolve %s key %s", expected.String(), label)
	}
	if !store.KeyPairTypeOk(expected, kp) {
		actualType, _ := store.KeyType(kp)
		return nil, fmt.Errorf("supplied key (%s) is not a valid %s key", actualType.String(), expected.String())
	}
	if _, serr := kp.Seed(); serr != nil {
		id, _ := kp.ID()
		return nil, fmt.Errorf("key %q does not contain a private seed", id)
	}
	return kp, nil
}

// storedSigner returns the first key in ids that has a seed in the keystore.
// With pqOnly it accepts only a post-quantum key.
func storedSigner(ks store.KeyStore, ids []string, pqOnly bool) nkeys.KeyPair {
	for _, id := range ids {
		kp, err := ks.GetKeyPair(id)
		if err != nil || kp == nil {
			continue
		}
		if _, err := kp.Seed(); err == nil && (!pqOnly || kp.Algorithm().IsPostQuantum()) {
			return kp
		}
		kp.Wipe()
	}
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
		return fmt.Errorf("reissue is only supported in non managed stores")
	}
	if p.force && p.outputFile != "" {
		return errors.New("--output-file requires outgoing operator key proof and cannot be combined with --force")
	}
	if p.outputFile != "" && ctx.CurrentCmd().Flags().Changed("convert-to-signing-key") && !p.turnIntoSigningKey {
		return errors.New("--output-file for SIGHUP operator rotation requires retaining the outgoing operator key in signing_keys")
	}
	op, err := s.ReadOperatorClaim()
	if err != nil {
		return err
	}
	retainOld := p.turnIntoSigningKey || p.outputFile != ""
	if op.StrictSigningKeyUsage && !retainOld && len(op.SigningKeys) == 0 {
		return fmt.Errorf("reissue of strict operator is only supported with signing keys present")
	}
	if p.algStr != "" {
		if _, err := parseSigningAlg(p.algStr, signingAlgFromKey(op.Subject)); err != nil {
			return err
		}
	}
	return nil
}

func accountHasPQKeys(claim *jwt.AccountClaims) bool {
	if claim == nil {
		return false
	}
	if nkeys.Algorithm(claim.PrincipalPublicKey()).IsPostQuantum() {
		return true
	}
	for sk := range claim.SigningKeys {
		if nkeys.Algorithm(sk).IsPostQuantum() {
			return true
		}
	}
	return false
}

func (p *reIssueOperator) Run(ctx ActionCtx) (store.Status, error) {
	var err error
	r := store.NewDetailedReport(true)
	fail := func(format string, a ...any) (store.Status, error) {
		err := fmt.Errorf(format, a...)
		r.AddError("%v", err)
		return r, err
	}
	s := ctx.StoreCtx().Store
	ks := ctx.StoreCtx().KeyStore
	if p.name != "" {
		if s, err = GetStoreForOperator(p.name); err != nil {
			r.AddError("failed to load operator %s: %v", p.name, err)
			return r, err
		}
		ks = store.NewKeyStore(p.name)
	}
	op, err := s.ReadOperatorClaim()
	if err != nil {
		r.AddError("failed to obtain operator: %v", err)
		return r, err
	}

	retainOld := p.turnIntoSigningKey || p.outputFile != ""

	// Require the outgoing operator root private key by default (unless --force is
	// explicitly passed for lost-key disaster recovery).
	var oldOpKP nkeys.KeyPair
	if !p.force {
		if p.oldKeyPath != "" {
			oldOpKP, err = resolvePrivateKey(p.oldKeyPath, nkeys.PrefixByteOperator, ks)
			if err != nil {
				r.AddError("invalid --old-key: %v", err)
				return r, err
			}
		} else {
			oldOpKP, err = ks.GetKeyPair(op.Subject)
			if err == nil && oldOpKP != nil {
				if _, serr := oldOpKP.Seed(); serr != nil {
					oldOpKP = nil
				}
			}
		}
		if oldOpKP == nil {
			return fail("outgoing operator root private key %q is required to authorize rotation (pass --old-key, or use --force only for lost-key disaster recovery requiring a nats-server restart)", op.Subject)
		}
		defer oldOpKP.Wipe()
		if !store.Match(op.Subject, oldOpKP) {
			oid, _ := oldOpKP.ID()
			return fail("outgoing operator key %q does not match current operator %q", oid, op.Subject)
		}
	}

	// Load existing accounts before overwriting the operator JWT in the store,
	// so PQ accounts signed by the outgoing operator key verify cleanly.
	var accounts []string
	var accountClaims map[string]*jwt.AccountClaims
	if !retainOld {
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
			keyVal, err = ks.GetSeed(keyVal)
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
			if kerr != nil {
				return fail("failed to resolve operator key from --private-key: %w", kerr)
			}
			if kp == nil {
				return fail("failed to resolve operator key from --private-key %s", redactKeyArg(keyVal))
			}
			if _, serr := kp.Seed(); serr != nil || !store.KeyPairTypeOk(nkeys.PrefixByteOperator, kp) {
				return fail("specified --private-key is not a valid operator seed")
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
		opKp, err = nkeys.CreatePair(nkeys.PrefixByteOperator, alg)
		if err != nil {
			r.AddError("failed to generate new operator identity: %v", err)
			return r, err
		}
	}
	defer opKp.Wipe()

	oldID := op.Subject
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
	if opID == oldID {
		return fail("new operator key matches current operator identity")
	}
	// Always forbid PQ -> classical operator downgrade and promoting an existing
	// subordinate signing key (even under --force).
	if nkeys.Algorithm(oldID).IsPostQuantum() && !opKp.Algorithm().IsPostQuantum() {
		return fail("cannot downgrade post-quantum operator to classical Ed25519")
	}
	if op.HasSigningKey(opID) {
		return fail("new operator key %q is already registered as a subordinate signing key", opID)
	}

	accountSigningKey := opKp
	if op.StrictSigningKeyUsage && !retainOld {
		// Resolve an operator signing key directly from op.SigningKeys using ks
		// (ignoring global KeyPathFlag which supplied the incoming root key, and
		// avoiding ctx.StoreCtx() which may point at a different or nil operator
		// when -n <operator> is used). Prefer a PQ signing key if any affected
		// account requires one.
		needPQ := false
		for _, acName := range accounts {
			if claim := accountClaims[acName]; claim != nil && claim.Issuer == oldID && accountHasPQKeys(claim) {
				needPQ = true
				break
			}
		}
		var selectedSK nkeys.KeyPair
		if needPQ {
			selectedSK = storedSigner(ks, op.SigningKeys, true)
		}
		if selectedSK == nil {
			selectedSK = storedSigner(ks, op.SigningKeys, false)
		}
		if selectedSK == nil {
			return fail("failed to obtain an operator signing key from keystore for strict operator")
		}
		defer selectedSK.Wipe()
		accountSigningKey = selectedSK
	}

	// Preflight check before storing the new operator key or JWT: ensure every
	// affected account can actually be re-signed by accountSigningKey so PQ
	// accounts are never stranded by rotating to a classical Ed25519 operator.
	if !retainOld {
		for _, acName := range accounts {
			claim := accountClaims[acName]
			if claim == nil || claim.Issuer != oldID {
				continue
			}
			if accountHasPQKeys(claim) && !accountSigningKey.Algorithm().IsPostQuantum() {
				return fail("cannot re-sign post-quantum account %q with classical operator key (%s)", acName, accountSigningKey.Algorithm().String())
			}
		}
	}

	oldFullPub := op.SubjectPublicKey()
	if oldFullPub == "" {
		oldFullPub = oldID
	}
	if retainOld {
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

	if p.outputFile != "" && !IsStdOut(p.outputFile) {
		expOut, eerr := Expand(p.outputFile)
		if eerr == nil {
			storeOpPath := s.Resolve(store.JwtName(s.GetName()))
			if filepath.Clean(expOut) == filepath.Clean(storeOpPath) {
				return fail("--output-file %q cannot overwrite the store's operator JWT file", p.outputFile)
			}
		}
		if err := WriteFile(p.outputFile, []byte(opJWT+"\n")); err != nil {
			r.AddError("failed to write operator jwt to %#q: %v", p.outputFile, err)
			return r, err
		}
	}

	if _, err := ks.Store(opKp); err != nil {
		r.AddError("failed to store new operator identity: %v", err)
		return r, err
	}
	if err := s.StoreRaw([]byte(opJWT)); err != nil {
		r.AddError("failed to store new operator jwt: %v", err)
		return r, err
	}
	r.AddOK("operator %q successfully changed identity to: %s", op.Name, opID)
	if p.outputFile != "" {
		if IsStdOut(p.outputFile) {
			if _, err := fmt.Fprintln(ctx.CurrentCmd().OutOrStdout(), opJWT); err != nil {
				r.AddError("failed to write operator jwt to stdout: %v", err)
				return r, err
			}
		} else {
			r.AddOK("wrote operator JWT to %#q", AbbrevHomePaths(p.outputFile))
		}
	}
	if retainOld {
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
		} else {
			r.AddOK("account %q re-signed", acName)
		}
	}
	return r, nil
}
