// Copyright 2018-2021 The NATS Authors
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
	"sync"
	"time"

	cli "github.com/nats-io/cliprompts/v2"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/internal/fips"
	"github.com/spf13/cobra"
)

func createPullCmd() *cobra.Command {
	var params PullParams
	cmd := &cobra.Command{
		Use:   "pull",
		Short: "Pull an operator or account jwt replacing the local jwt with the server's version",
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunAction(cmd, args, &params)
		},
	}

	cmd.Flags().BoolVarP(&params.All, "all", "A", false, "operator and all accounts under the operator")
	cmd.Flags().BoolVarP(&params.Overwrite, "overwrite-newer", "F", false, "overwrite local JWTs that are newer than remote")
	cmd.Flags().StringVarP(&params.sysAcc, "system-account", "", "", "System account for use with nats-resolver enabled nats-server. (Default is system account specified by operator)")
	cmd.Flags().StringVarP(&params.sysAccUser, "system-user", "", "", "System account user for use with nats-resolver enabled nats-server. (Default to temporarily generated user)")

	bindClientTLSFlags(cmd.Flags())

	params.AccountContextParams.BindFlags(cmd)
	return cmd
}

func init() {
	rootCmd.AddCommand(createPullCmd())
}

type PullParams struct {
	AccountContextParams
	All        bool
	Jobs       PullJobs
	Overwrite  bool
	sysAccUser string // when present use
	sysAcc     string
}

type PullJob struct {
	Name       string
	ASU        string
	Err        error
	StoreErr   error
	LocalClaim jwt.Claims

	PullStatus *store.Report
}

func (j *PullJob) Token(s *store.Store) (string, error) {
	if len(j.PullStatus.Data) == 0 {
		return "", errors.New("no data")
	}
	token, err := jwt.ParseDecoratedJWT(j.PullStatus.Data)
	if err != nil {
		return "", err
	}
	token = strings.TrimSpace(token)
	j.PullStatus.Data = []byte(token)
	c, ok := store.UnverifiedClaims[jwt.Claims](token)
	if !ok {
		return "", errors.New("unable to parse the token")
	}
	switch c.(type) {
	case *jwt.AccountClaims, *jwt.OperatorClaims:
		return token, nil
	default:
		return "", fmt.Errorf("unsupported token type: %q", c.ClaimType())
	}
}

func (j *PullJob) Run() {
	if j.PullStatus != nil {
		// already ran
		return
	}
	s, err := store.PullAccount(j.ASU)
	if err != nil {
		j.Err = err
		return
	}
	ps, ok := s.(*store.Report)
	if !ok {
		j.Err = errors.New("unable to convert pull status")
		return
	}
	j.PullStatus = ps
}

type PullJobs []*PullJob

func (p *PullParams) SetDefaults(ctx ActionCtx) error {
	return p.AccountContextParams.SetDefaults(ctx)
}

func (p *PullParams) PreInteractive(ctx ActionCtx) error {
	var err error
	tc := GetConfig()
	p.All, err = cli.Confirm(fmt.Sprintf("pull operator %q and all accounts", tc.Operator), true)
	if err != nil {
		return err
	}
	if !p.All {
		if err := p.AccountContextParams.Edit(ctx); err != nil {
			return err
		}
	}
	return nil
}

func (p *PullParams) Load(ctx ActionCtx) error {
	return nil
}

func (p *PullParams) PostInteractive(ctx ActionCtx) error {
	return nil
}

func (p *PullParams) Validate(ctx ActionCtx) error {
	if !p.All && p.Name == "" {
		return errors.New("specify --all or --account")
	}
	oc, err := ctx.StoreCtx().Store.ReadOperatorClaim()
	if err != nil {
		return err
	}
	if oc.AccountServerURL == "" {
		return fmt.Errorf("operator %q doesn't set account server url - unable to pull", ctx.StoreCtx().Operator.Name)
	}
	if IsResolverURL(oc.AccountServerURL) && !p.All {
		return fmt.Errorf("operator %q can only pull all jwt - unable to pull by account", ctx.StoreCtx().Operator.Name)
	}
	return nil
}

func (p *PullParams) setupJobs(ctx ActionCtx) error {
	s := ctx.StoreCtx().Store
	oc, err := s.ReadOperatorClaim()
	if err != nil {
		return err
	}
	if p.All {
		u, err := OperatorJwtURL(oc)
		if err != nil {
			return err
		}
		// in ngs we are in v2 operator, so lets try /jwt/v2/operator first
		uv2 := strings.Replace(u, "/jwt/v1/operator", "/jwt/v2/operator", 1)
		j := PullJob{ASU: uv2, Name: oc.Name, LocalClaim: oc}
		j.Run()
		if j.Err == nil {
			p.Jobs = append(p.Jobs, &j)
		} else {
			j = PullJob{ASU: u, Name: oc.Name, LocalClaim: oc}
			p.Jobs = append(p.Jobs, &j)
		}
		tc := GetConfig()
		accounts, err := tc.ListAccounts()
		if err != nil {
			return err
		}
		for _, v := range accounts {
			ac, err := s.ReadAccountClaim(v)
			if err != nil {
				return err
			}
			u, err := AccountJwtURL(oc, ac)
			if err != nil {
				return err
			}
			j := PullJob{ASU: u, Name: ac.Name, LocalClaim: ac}
			p.Jobs = append(p.Jobs, &j)
		}
	} else {
		ac, err := s.ReadAccountClaim(p.Name)
		if err != nil {
			return err
		}
		u, err := AccountJwtURL(oc, ac)
		if err != nil {
			return err
		}
		j := PullJob{ASU: u, Name: ac.Name, LocalClaim: ac}
		p.Jobs = append(p.Jobs, &j)
	}

	return nil
}

func (p *PullParams) maybeStoreJWT(ctx ActionCtx, sub *store.Report, token string, expected jwt.Claims, packSubject string) {
	s := ctx.StoreCtx().Store
	ut, err := jwt.ParseUnverified(strings.TrimSpace(token))
	if err != nil {
		sub.AddError("error decoding remote token: %v %s", err, token)
		return
	}
	op, oerr := s.ReadOperatorClaim()
	if oerr != nil {
		sub.AddError("error reading local operator claim: %v", oerr)
		return
	}
	remoteClaim, err := store.VerifyToken(ut, s.IssuerResolver(ut, ""))
	switch {
	case err == nil:
	case !errors.Is(err, jwt.ErrIssuerKeyRequired):
		sub.AddError("error decoding remote token: %v %s", err, token)
		return
	case ut.Type() != jwt.AccountClaim:
		// an operator signs itself, an issuer that isn't one of its own keys
		// is never right
		sub.AddError("%s %q: signature not verified - issuer %q is not a key of the operator",
			ut.Type(), ut.UnverifiedClaims().Claims().Name, ut.Issuer())
		return
	default:
		// a post-quantum account whose issuer the local operator JWT doesn't
		// have can't be verified at all
		p.refuseUnknownSigner(sub, s, op, ut.UnverifiedClaims().Claims().Name, ut.Issuer())
		return
	}
	switch rc := remoteClaim.(type) {
	case *jwt.OperatorClaims:
		if packSubject != "" {
			sub.AddError("unexpected operator claim in account pack response")
			return
		}
		if expected != nil {
			if _, ok := expected.(*jwt.OperatorClaims); !ok {
				sub.AddError("expected account claim but received operator claim")
				return
			}
		}
		if rc.Subject != op.Subject {
			sub.AddError("pulled operator subject %q does not match local operator %q", rc.Subject, op.Subject)
			return
		}
		if msg := operatorSignerWarning(rc); msg != "" {
			sub.AddWarning("%s", msg)
		}
	case *jwt.AccountClaims:
		if expected != nil {
			expAC, ok := expected.(*jwt.AccountClaims)
			if !ok {
				sub.AddError("expected operator claim but received account claim")
				return
			}
			if rc.Subject != expAC.Subject {
				sub.AddError("pulled account subject %q does not match requested account %q", rc.Subject, expAC.Subject)
				return
			}
		}
		if packSubject != "" && store.CanonicalKeyID(packSubject) != rc.Subject {
			sub.AddError("pulled pack account subject %q does not match key %q", rc.Subject, packSubject)
			return
		}
		if !op.DidSign(rc) {
			// an ed25519 account verifies on its own, but its issuer may still
			// be a key the local operator JWT doesn't have
			p.refuseUnknownSigner(sub, s, op, rc.Name, rc.Issuer)
			return
		}
	default:
		sub.AddError("unsupported remote claim type %q", remoteClaim.ClaimType())
		return
	}

	cd := remoteClaim.Claims()
	orig := int64(0)
	if _, isOp := remoteClaim.(*jwt.OperatorClaims); isOp {
		orig = op.IssuedAt
	} else if localClaim, err := s.ReadAccountClaim(cd.Name); err == nil {
		orig = localClaim.IssuedAt
	}
	remote := cd.IssuedAt
	if (orig > remote) && !p.Overwrite {
		sub.AddError("local jwt for %q is newer than remote version - specify --overwrite-newer to overwrite", cd.Name)
		return
	}
	if err := s.StoreRaw([]byte(token)); err != nil {
		sub.AddError("error storing %q: %v", cd.Name, err)
		return
	}
	sub.AddOK("stored %s %q", remoteClaim.ClaimType(), cd.Name)
	if sub.OK() {
		sub.Label = fmt.Sprintf("pulled %q from the account server", cd.Name)
	}
}

// refuseUnknownSigner refuses an account its local operator didn't sign. When
// the issuer is an operator key, the operator most likely changed its signing
// keys, so it says how to update the operator JWT; for every key type alike.
func (p *PullParams) refuseUnknownSigner(sub *store.Report, s *store.Store, op *jwt.OperatorClaims, name, issuer string) {
	if !store.IsPublicKey(nkeys.PrefixByteOperator, issuer) {
		sub.AddError("pulled account %q is not signed by local operator %q", name, op.Name)
		return
	}
	msg := fmt.Sprintf("account %q is signed by a key the local operator JWT doesn't have.\n"+
		"the operator's signing keys have changed: you'll need to update the\n"+
		"operator JWT and possibly refresh all the accounts in your workspace.\n"+
		"before doing this, make a backup of your environment, then ", name)
	// pull --all already fetched the operator from an account server, and a
	// nats-resolver doesn't serve it: either way it comes from its owner
	if p.All || IsResolverURL(op.AccountServerURL) {
		msg += fmt.Sprintf("get the current operator JWT\nfrom the operator's owner, copy it to %s, and run:\n\n  nsc pull --all",
			AbbrevHomePaths(s.Resolve(store.JwtName(s.GetName()))))
	} else {
		msg += "run:\n\n  nsc pull --all"
	}
	sub.AddError("%s", msg)
}

func (p *PullParams) Run(ctx ActionCtx) (store.Status, error) {
	r := store.NewDetailedReport(true)
	if op, err := ctx.StoreCtx().Store.ReadOperatorClaim(); err != nil {
		r.AddError("could not read operator claim: %v", err)
		return r, err
	} else if op.AccountServerURL == "" {
		err := fmt.Errorf("operator has no account server url")
		r.AddError("operator %s: %v", op.Name, err)
		return r, err
	} else if url := op.AccountServerURL; IsResolverURL(url) {
		subR := store.NewReport(store.OK, `pull from cluster using system account`)
		r.Add(subR)
		ib := nats.NewInbox()
		_, opt, err := getSystemAccountUser(ctx, p.sysAcc, p.sysAccUser, ib, "$SYS.REQ.CLAIMS.PACK")
		if err != nil {
			subR.AddError("failed to obtain system user: %v", err)
			return r, nil
		}
		if err := fips.CheckWebSocketURL(url); err != nil {
			subR.AddError("%v", err)
			return r, nil
		}
		nc, err := nats.Connect(url, createDefaultToolOptions("nsc_pull", ctx, opt)...)
		if err != nil {
			subR.AddError("failed to connect to %s: %v", url, err)
			return r, nil
		}
		defer nc.Close()

		sub, err := nc.SubscribeSync(ib)
		if err != nil {
			subR.AddError("failed to subscribe to response subject: %v", err)
			return r, nil
		}
		if err := nc.PublishRequest("$SYS.REQ.CLAIMS.PACK", ib, nil); err != nil {
			subR.AddError("failed to pull accounts: %v", err)
			return r, nil
		}
		for {
			if resp, err := sub.NextMsg(time.Second); err != nil {
				subR.AddError("failed to get response to pull: %v", err)
				break
			} else if msg := string(resp.Data); msg == "" { // empty response means end
				break
			} else if tk := strings.Split(string(resp.Data), "|"); len(tk) != 2 {
				subR.AddError("pull response bad")
				break
			} else {
				p.maybeStoreJWT(ctx, subR, tk[1], nil, tk[0])
			}
		}
		return r, nil
	}

	ctx.CurrentCmd().SilenceUsage = true
	if err := p.setupJobs(ctx); err != nil {
		return nil, err
	}
	var wg sync.WaitGroup
	wg.Add(len(p.Jobs))
	for _, j := range p.Jobs {
		go func(j *PullJob) {
			defer wg.Done()
			j.Run()
		}(j)
	}
	wg.Wait()

	for _, j := range p.Jobs {
		sub := store.NewReport(store.OK, "pull %q from the account server", j.Name)
		sub.Opt = store.DetailsOnErrorOrWarning
		r.Add(sub)
		if j.PullStatus != nil {
			sub.Add(store.HoistChildren(j.PullStatus)...)
		}
		if j.Err != nil {
			sub.AddFromError(j.Err)
			continue
		}
		if j.PullStatus.OK() {
			token, err := j.Token(ctx.StoreCtx().Store)
			if err != nil {
				sub.AddFromError(err)
				continue
			}
			p.maybeStoreJWT(ctx, sub, token, j.LocalClaim, "")
		}
	}
	return r, nil
}
