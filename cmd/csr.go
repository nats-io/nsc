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
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

// csrCmd groups the requests an account owner sends to a third-party operator.
var csrCmd = &cobra.Command{
	Use:   "csr",
	Short: "Request changes to an account from a third-party operator",
}

func init() {
	GetRootCmd().AddCommand(csrCmd)
	csrCmd.AddCommand(createCsrCreateIDChangeRequestCmd())
	csrCmd.AddCommand(createCsrProcessIDChangeRequestCmd())
}

func createCsrCreateIDChangeRequestCmd() *cobra.Command {
	var params CsrCreateIDChangeParams
	cmd := &cobra.Command{
		Use:   "create-id-change-request",
		Short: "Create a request for the operator to change an account's identity key",
		Long: `Creates a new post-quantum identity key and a new post-quantum signing key for
the account, stores them in the keystore, and writes a request asking the operator to
make them the account's identity and signing key. The account's current identity key
signs the request.

The current identity key is read from the keystore, or from -K (a seed or a path to
one; never stored). Instead of generating the new keys, --new-key and --new-signing-key
take their seeds or paths to them; a key given this way is not stored, and must be
imported (nsc import keys --dir) before signing with it after the change. --alg applies
only to keys that are generated.

The stored account does not change. Send the request to the operator over a channel
the operator trusts, and give the operator the printed fingerprint through it. The
operator checks and applies the request with "nsc csr process-id-change-request".`,
		Example: `nsc csr create-id-change-request -a A -o A-change.jwt
nsc csr create-id-change-request -a A --alg mldsa65 --expires 30m -o A-change.jwt
nsc csr create-id-change-request -a A -K A-identity.nk --new-key A-new.nk --new-signing-key A-sk.nk -o A-change.jwt`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}
	params.AccountContextParams.BindFlags(cmd)
	cmd.Flags().StringVar(&params.algStr, "alg", "mldsa44", "post-quantum key algorithm of the new keys (mldsa44, mldsa65, mldsa87)")
	cmd.Flags().DurationVar(&params.expires, "expires", time.Hour, "how long the request is valid")
	cmd.Flags().StringVarP(&params.outputFile, "output-file", "o", "", "file to write the request to ('--' for stdout)")
	cmd.Flags().StringVar(&params.newKeyPath, "new-key", "", "seed or path to seed of the new identity key, instead of generating one (not stored)")
	cmd.Flags().StringVar(&params.newSKPath, "new-signing-key", "", "seed or path to seed of the new signing key, instead of generating one (not stored)")
	return cmd
}

type CsrCreateIDChangeParams struct {
	AccountContextParams
	algStr     string
	expires    time.Duration
	outputFile string
	newKeyPath string
	newSKPath  string

	op          *jwt.OperatorClaims
	claim       *jwt.AccountClaims
	current     nkeys.KeyPair
	newIdentity nkeys.KeyPair
	newSK       nkeys.KeyPair
	genIdentity bool
	genSK       bool
}

func (p *CsrCreateIDChangeParams) SetDefaults(ctx ActionCtx) error {
	return p.AccountContextParams.SetDefaults(ctx)
}

func (p *CsrCreateIDChangeParams) PreInteractive(ctx ActionCtx) error {
	return p.AccountContextParams.Edit(ctx)
}

func (p *CsrCreateIDChangeParams) Load(ctx ActionCtx) error {
	if err := p.AccountContextParams.Validate(ctx); err != nil {
		return err
	}
	s := ctx.StoreCtx().Store
	var err error
	if p.op, err = s.ReadOperatorClaim(); err != nil {
		return err
	}
	p.claim, err = s.ReadAccountClaim(p.AccountContextParams.Name)
	return err
}

func (p *CsrCreateIDChangeParams) PostInteractive(_ ActionCtx) error {
	return nil
}

func (p *CsrCreateIDChangeParams) Validate(ctx ActionCtx) (err error) {
	// Run wipes the keys; when Validate fails, Run doesn't
	defer func() {
		if err != nil {
			wipeKeys(p.current, p.newIdentity, p.newSK)
		}
	}()
	if p.outputFile == "" {
		return errors.New("--output-file is required")
	}
	if !nkeys.Algorithm(p.op.Subject).IsPostQuantum() {
		return fmt.Errorf("operator %q is not post-quantum: update the operator JWT with `nsc pull` or `nsc add operator --force -u <operator jwt>` once the operator has run `nsc reissue operator`", p.op.Name)
	}
	if p.expires <= 0 {
		return errors.New("--expires must be positive")
	}
	if p.claim.PrincipalID() == "" {
		return fmt.Errorf("account %q has no valid identity key", p.claim.Name)
	}
	ks := ctx.StoreCtx().KeyStore
	if p.current, err = resolveCurrentAccountKey(ks, p.claim, "-K", KeyPathFlag); err != nil {
		return err
	}
	// generated keys are stored in Run; given keys never are
	if p.newIdentity, p.genIdentity, err = resolveNewIDChangeKey(ks, "--new-key", p.newKeyPath, p.algStr); err != nil {
		return err
	}
	if p.newSK, p.genSK, err = resolveNewIDChangeKey(ks, "--new-signing-key", p.newSKPath, p.algStr); err != nil {
		return err
	}
	newID, _ := p.newIdentity.ID()
	skID, _ := p.newSK.ID()
	return checkIDChangeNewKeys(p.claim, newID, skID)
}

// resolveNewIDChangeKey is resolveNewAccountKey refusing a public key: the
// request proves the new keys are held.
func resolveNewIDChangeKey(ks store.KeyStore, flag, val, algStr string) (nkeys.KeyPair, bool, error) {
	if store.IsPublicKey(nkeys.PrefixByteAccount, val) {
		return nil, false, fmt.Errorf("%s needs a seed or a path to one, not a public key: the request proves the key is held", flag)
	}
	return resolveNewAccountKey(ks, flag, val, algStr, nkeys.AlgMLDSA44)
}

func (p *CsrCreateIDChangeParams) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	ks := ctx.StoreCtx().KeyStore
	defer wipeKeys(p.current, p.newIdentity, p.newSK)

	nbf := time.Now().Unix()
	exp := nbf + int64(p.expires/time.Second)
	token, err := encodeIDChangeRequest(p.claim.Subject, p.op.Subject, nbf, exp, p.current, p.newIdentity, p.newSK)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the id change request: %w", err)
	}

	newID, _ := p.newIdentity.ID()
	skID, _ := p.newSK.ID()
	// generated keys are stored before the request exists; given keys never
	for _, k := range []struct {
		what string
		kp   nkeys.KeyPair
		id   string
		gen  bool
	}{{"identity", p.newIdentity, newID, p.genIdentity}, {"signing", p.newSK, skID, p.genSK}} {
		if !k.gen {
			r.AddOK("using the given new %s key %q (%s), not stored", k.what, k.id, k.kp.Algorithm().String())
			r.AddWarning("the new %s key %q is not in the keystore: import it with `nsc import keys --dir` before signing with it after the change", k.what, k.id)
			continue
		}
		if _, err := ks.Store(k.kp); err != nil {
			return nil, fmt.Errorf("failed to store a new key: %w", err)
		}
		r.AddOK("generated and stored new %s key %q (%s)", k.what, k.id, k.kp.Algorithm().String())
	}
	if KeyPathFlag != "" {
		r.AddOK("signed with the current identity key from -K, not stored")
	}

	if err := writeOutput(ctx, r, p.outputFile, "id change request", token); err != nil {
		return nil, err
	}
	r.AddOK("account %q (%s) asks operator %q to change its identity", p.claim.Name, p.claim.Subject, p.op.Subject)
	r.AddOK("from: %s", p.claim.PrincipalID())
	r.AddOK("to:   %s", newID)
	r.AddOK("fingerprint: %s", jwtFingerprint(token))
	r.AddOK("the request is valid until %s; send it to the operator, and give the operator the fingerprint over a channel it trusts",
		time.Unix(exp, 0).UTC().Format(time.RFC3339))
	return r, nil
}

func createCsrProcessIDChangeRequestCmd() *cobra.Command {
	var params CsrProcessIDChangeParams
	cmd := &cobra.Command{
		Use:   "process-id-change-request",
		Short: "Check an account's id change request and reissue the account (operator)",
		Long: `Checks an account owner's id change request and, if it holds, reissues the
operator's own copy of the account: the new identity key becomes the account's
identity, the new signing key is added, and the old identity key stays as a signing key
unless strict signing key usage is on. Nothing else in the account changes.

Compare the printed fingerprint with the one the owner gave over a trusted channel, or
pass it with --fingerprint. Then deploy the account with "nsc push".`,
		Example: `nsc csr process-id-change-request --in A-change.jwt
nsc csr process-id-change-request --in A-change.jwt --fingerprint <hex>`,
		Args:         cobra.NoArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}
	cmd.Flags().StringVar(&params.in, "in", "", "file holding the id change request")
	cmd.Flags().StringVar(&params.fingerprint, "fingerprint", "", "expected fingerprint (hex sha-256) of the request")
	cmd.Flags().DurationVar(&params.maxAge, "max-age", defaultIDChangeMaxAge, "longest validity window accepted")
	cmd.Flags().DurationVar(&params.clockSkew, "clock-skew", defaultIDChangeClockSkew, "clock skew allowed when checking the validity window")
	return cmd
}

type CsrProcessIDChangeParams struct {
	SignerParams
	in          string
	fingerprint string
	maxAge      time.Duration
	clockSkew   time.Duration

	token string
	op    *jwt.OperatorClaims
}

func (p *CsrProcessIDChangeParams) SetDefaults(ctx ActionCtx) error {
	p.SignerParams.SetDefaults(nkeys.PrefixByteOperator, false, ctx)
	return nil
}

func (p *CsrProcessIDChangeParams) PreInteractive(_ ActionCtx) error {
	return nil
}

func (p *CsrProcessIDChangeParams) Load(ctx ActionCtx) error {
	if p.in == "" {
		return errors.New("--in is required")
	}
	d, err := Read(p.in)
	if err != nil {
		return err
	}
	p.token = string(d)
	p.op, err = ctx.StoreCtx().Store.ReadOperatorClaim()
	return err
}

func (p *CsrProcessIDChangeParams) PostInteractive(_ ActionCtx) error {
	return nil
}

func (p *CsrProcessIDChangeParams) Validate(ctx ActionCtx) error {
	if ctx.StoreCtx().Store.IsManaged() {
		return errors.New("processing an id change request needs the operator's store with its signing key; this store is managed")
	}
	if p.maxAge <= 0 {
		return errors.New("--max-age must be positive")
	}
	if p.clockSkew < 0 {
		return errors.New("--clock-skew must not be negative")
	}
	return requirePQOperator(p.op)
}

func (p *CsrProcessIDChangeParams) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	s := ctx.StoreCtx().Store

	// what the request says, before it is checked; run prints the report
	// with the error
	r.AddOK("fingerprint: %s", jwtFingerprint(p.token))
	accountID, from, to := peekIDChangeRequest(p.token)
	if accountID == "" {
		return r, errNotIDChangeRequest
	}
	r.AddOK("account: %s", accountID)
	r.AddOK("from: %s", from)
	r.AddOK("to:   %s", to)

	name, ac, ok := s.AccountByID(accountID)
	if !ok || ac == nil {
		return r, fmt.Errorf("account %q is not in the operator's store", accountID)
	}
	check := idChangeCheck{
		OperatorID:  p.op.Subject,
		Fingerprint: p.fingerprint,
		Now:         time.Now(),
		MaxAge:      p.maxAge,
		ClockSkew:   p.clockSkew,
	}
	req, err := check.verify(p.token, ac)
	if err != nil {
		return r, err
	}
	if p.fingerprint != "" {
		r.AddOK("the fingerprint matches")
	}

	strict := p.op.StrictSigningKeyUsage || ac.StrictSigningKeyUsage
	next, err := rotateAccountPrincipal(ac, req.NewPublicKey, !strict, req.SigningKey)
	if err != nil {
		return r, err
	}
	if err := resolvePQOperatorSigner(ctx, &p.SignerParams, ac.Issuer); err != nil {
		return r, err
	}
	token, err := signAccount(p.signerKP, next)
	if err != nil {
		return r, err
	}
	if err := s.StoreRaw([]byte(token)); err != nil {
		return r, fmt.Errorf("failed to store the reissued account: %w", err)
	}

	r.AddOK("reissued account %q (ID %s unchanged): identity %s, new signing key %s", name, next.Subject, req.NewID, req.SigningKeyID)
	if strict {
		r.AddOK("strict signing key usage is on: the old identity %s was not kept", req.OldID)
	} else {
		r.AddOK("kept the old identity %s as a signing key", req.OldID)
	}
	warnReissuedAccount(ctx, r, p.op, next, p.signerKP)
	r.AddOK("deploy the account with `nsc push -a %s`, and send it to the owner if they can't pull it", name)
	return r, nil
}
