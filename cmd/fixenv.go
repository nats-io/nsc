// Copyright 2018-2022 The NATS Authors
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
	"path/filepath"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nuid"
	"github.com/spf13/cobra"

	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nsc/v2/internal/fips"
)

func init() {
	GetRootCmd().AddCommand(createFixCmd())
}

type FixCmd struct {
	in        []string
	out       string
	creds     bool
	operators int
	accounts  int
	users     int
	nkeys     int

	Keys              map[string]string
	KeyToPrincipalKey map[string]string
	Operators         map[string]*OT
}

type OT struct {
	OC         jwt.OperatorClaims
	Jwts       map[string]string
	Paths      map[string]string
	Accounts   map[string]*jwt.AccountClaims
	ActToUsers map[string]jwt.StringList
}

func NewOT() *OT {
	var ot OT
	ot.Jwts = make(map[string]string)
	ot.Paths = make(map[string]string)
	ot.Accounts = make(map[string]*jwt.AccountClaims)
	ot.ActToUsers = make(map[string]jwt.StringList)
	return &ot
}

func createFixCmd() *cobra.Command {
	var params FixCmd

	var cmd = &cobra.Command{
		Use:   "fix",
		Short: "rebuilds a project tree from jwts, nk and cred files found in the input directories",
		Example: `nsc fix --in <dir>,<dir2>,<dir3> --out <outdir>
nsc fix --in <dir> --in <dir2> --out <outdir>

If you have user cred files, you can read user JWTs and nkeys from them by 
specifying the --creds option:

nsc fix --creds --in <dir> --out <outdir>

If successful, it will place jwts into <outdir>/operators and nkeys into 
<outdir>/keys. You can then define the NKEYS_PATH environment, and cd to 
the directory:

> export NKEYS_PATH=<outdir>/keys
> cd <outdir>/operators
> nsc list operators

Cases that won't be handled correctly include importing from multiple 
directories where user JWTs or cred files have the same user name, 
but different user keys issued by the same account. The last issued
cred or user jwt will win.
`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := RunStoreLessAction(cmd, args, &params); err != nil {
				return err
			}
			if params.operators > 0 {
				cmd.Printf("stored %d operators\n", params.operators)
				cmd.Printf("stored %d accounts\n", params.accounts)
				cmd.Printf("stored %d users\n", params.users)
				cmd.Printf("stored %d nkeys\n", params.nkeys)
				cmd.Println()
				if params.nkeys > 0 {
					cmd.Printf("export NKEYS_PATH=%s\n", filepath.Join(params.out, "keys"))
					cmd.Printf("cd %s\n", filepath.Join(params.out, "operators"))
				} else {
					cmd.Printf("cd %s\n", filepath.Join(params.out, "operators"))
				}
				cmd.Println("nsc list operators")
			}
			return nil
		},
		Hidden: true,
	}

	cmd.Flags().StringSliceVarP(&params.in, "in", "", nil, "input paths")
	cmd.Flags().StringVarP(&params.out, "out", "", "", "output dir")
	cmd.Flags().BoolVarP(&params.creds, "creds", "", false, "import creds")
	cmd.MarkFlagRequired("in")

	return cmd
}

func (p *FixCmd) SetDefaults(ctx ActionCtx) error {
	p.Keys = make(map[string]string)
	p.KeyToPrincipalKey = make(map[string]string)
	p.Operators = make(map[string]*OT)
	return nil
}

func (p *FixCmd) PreInteractive(ctx ActionCtx) error {
	return nil
}

func (p *FixCmd) Load(ctx ActionCtx) error {
	return nil
}

func (p *FixCmd) PostInteractive(ctx ActionCtx) error {
	return nil
}

func (p *FixCmd) Validate(ctx ActionCtx) error {
	return nil
}

func (p *FixCmd) Run(ctx ActionCtx) (store.Status, error) {
	ctx.CurrentCmd().SilenceUsage = true
	rr := store.NewReport(store.OK, "")
	// Load all the keys
	kr, err := p.LoadNKeys(ctx)
	rr.Add(kr)
	if err != nil {
		return rr, err
	}

	lr, err := p.LoadOperators(ctx)
	rr.Add(lr)
	if err != nil {
		return rr, err
	}

	ar, err := p.LoadAccounts(ctx)
	rr.Add(ar)
	if err != nil {
		return rr, err
	}

	ur, err := p.LoadUsers(ctx)
	rr.Add(ur)
	if err != nil {
		return rr, err
	}

	if p.creds {
		cr, err := p.LoadCreds(ctx)
		rr.Add(cr)
		if err != nil {
			return rr, err
		}
	}

	if len(p.Operators) == 0 {
		return nil, fmt.Errorf("no operator found")
	}

	if err := p.Regenerate(rr); err != nil {
		return rr, err
	}

	return rr, nil
}

func (p *FixCmd) Regenerate(rr *store.Report) error {
	if p.out == "" {
		p.out = fmt.Sprintf("./fix_%s", nuid.Next())
	}
	var err error
	p.out, err = Expand(p.out)
	if err != nil {
		rr.AddError("error expanding destination directory %#q: %v", p.out, err)
		return err
	}
	if err := os.MkdirAll(p.out, 0700); err != nil {
		rr.AddError("error creating destination directory %#q: %v", p.out, err)
		return err
	}
	store.KeyStorePath = filepath.Join(p.out, "keys")

	gr := store.NewReport(store.OK, "Generate")
	rr.Add(gr)

	for _, ot := range p.Operators {
		name := ot.OC.Name
		if strings.Contains(name, " ") {
			ops, err := GetWellKnownOperators()
			if err == nil {
				for _, o := range ops {
					if strings.HasPrefix(o.AccountServerURL, ot.OC.AccountServerURL) {
						name = o.Name
						break
					}
				}
			}
		}
		or := store.NewReport(store.OK, "operator %s [%s]", name, ot.OC.Subject)
		gr.Add(or)

		keys := []string{ot.OC.Subject}
		keys = append(keys, ot.OC.SigningKeys...)

		var nk store.NamedKey
		nk.Name = name
		for _, k := range keys {
			kp := p.kp(k)
			if kp != nil {
				nk.KP = *kp
				break
			}
		}

		ks := store.NewKeyStore(nk.Name)
		s, err := store.CreateStore(nk.Name, filepath.Join(p.out, "operators"), &nk)
		if err != nil {
			or.AddError("error creating store: %v", err)
			continue
		}

		if err := s.StoreRaw([]byte(ot.Jwts[ot.OC.Subject])); err != nil {
			or.AddError("error storing %#q: %v", ot.Paths[ot.OC.Subject], err)
			continue
		}
		p.operators++

		for _, sk := range keys {
			skp := p.kp(sk)
			if skp != nil {
				_, err := ks.Store(*skp)
				if err != nil {
					or.AddError("error storing key %s: %v", sk, err)
					continue
				}
				or.AddOK("stored key %s", sk)
				p.nkeys++
			}
		}
		or.AddOK("stored operator")

		for ak, ac := range ot.Accounts {
			ar := store.NewReport(store.OK, "account %s [%s]", ac.Name, ac.Subject)
			or.Add(ar)

			atok := ot.Jwts[ak]
			if err := s.StoreRaw([]byte(atok)); err != nil {
				ar.AddError("error storing %#q: %v", ot.Paths[ak], err)
				continue
			}
			ar.AddOK("stored account")
			p.accounts++

			akeys := []string{}
			seenAccKeys := make(map[string]struct{})
			addAccKey := func(k string) {
				id := store.CanonicalKeyID(k)
				if id == "" {
					return
				}
				if _, dup := seenAccKeys[id]; dup {
					return
				}
				seenAccKeys[id] = struct{}{}
				akeys = append(akeys, id)
			}
			addAccKey(ac.Subject)
			addAccKey(ac.PrincipalID())
			for _, sk := range ac.SigningKeys.Keys() {
				addAccKey(sk)
			}

			for _, k := range akeys {
				kp := p.kp(k)
				if kp != nil {
					_, err := ks.Store(*kp)
					if err != nil {
						ar.AddError("error storing key %s: %v", k, err)
						continue
					}
					or.AddOK("stored key %s", k)
					p.nkeys++
				}
			}

			// the curve (xkey) used by the authorization callout is not a
			// signing key, but it belongs to the account
			if xk := ac.Authorization.XKey; xk != "" {
				if xkp := p.kp(xk); xkp != nil {
					if _, err := ks.Store(*xkp); err != nil {
						ar.AddError("error storing curve key %s: %v", xk, err)
					} else {
						ar.AddOK("stored curve key %s", xk)
						p.nkeys++
					}
				}
			}

			// user name to the file it was stored from
			stored := map[string]string{}
			for _, uk := range ot.ActToUsers[ac.Subject] {
				utok := ot.Jwts[uk]
				uc, uerr := p.decodeUserJwtToken(utok)
				if uerr != nil || uc == nil {
					ar.AddError("error decoding user %s %#q: %v", uk, ot.Paths[uk], uerr)
					continue
				}
				// two users with the same name: neither replaces the other,
				// the user decides which to keep
				if from, ok := stored[uc.Name]; ok {
					ar.AddWarning("duplicate user %q in account %q ignored: %#q, kept %#q", uc.Name, ac.Name, ot.Paths[uk], from)
					continue
				}

				ur := store.NewReport(store.OK, "user %s [%s]", uc.Name, uk)
				ar.Add(ur)
				if err := s.StoreRaw([]byte(utok)); err != nil {
					ur.AddError("error storing user %#q: %v", ot.Paths[uk], err)
					continue
				}
				stored[uc.Name] = ot.Paths[uk]
				p.users++

				ukp := p.kp(uk)
				if ukp != nil {
					_, err := ks.Store(*ukp)
					if err != nil {
						ur.AddError("error storing user key: %v", err)
						continue
					}
					or.AddOK("stored key %s", uk)
					p.nkeys++

					d, err := GenerateConfig(s, ac.Name, uc.Name, *ukp)
					if err != nil {
						ur.AddError("error generating creds file: %v", err)
						continue
					}
					cfp, err := ks.MaybeStoreUserCreds(ac.Name, uc.Name, d)
					if err != nil {
						ur.AddError("error storing creds file: %v", err)
						continue
					}
					ur.AddOK("stored creds file %s", cfp)
				}
			}
		}
	}
	return nil
}

func (p *FixCmd) kp(k string) *nkeys.KeyPair {
	seed := p.Keys[k]
	if seed == "" {
		seed = p.Keys[store.CanonicalKeyID(k)]
	}
	if seed != "" {
		kp, err := nkeys.FromSeed([]byte(seed))
		if err != nil {
			return nil
		}
		return &kp
	}
	return nil
}

func (p *FixCmd) resolveIssuerKey(issuerID string) (string, bool) {
	if nkeys.IsValidPublicKey(issuerID) {
		return issuerID, true
	}
	for _, ot := range p.Operators {
		if pub, ok := ot.OC.ResolveKey(issuerID); ok {
			return pub, true
		}
		for _, ac := range ot.Accounts {
			if ac == nil {
				continue
			}
			if pub, ok := ac.ResolveKey(issuerID); ok {
				return pub, true
			}
		}
	}
	if kp := p.kp(issuerID); kp != nil {
		if pub, err := (*kp).PublicKey(); err == nil && pub != "" {
			return pub, true
		}
	}
	return "", false
}

func (p *FixCmd) decodeClaimToken(tok string) (jwt.Claims, error) {
	ut, err := jwt.ParseUnverified(tok)
	if err != nil {
		return nil, err
	}
	return store.VerifyToken(ut, p.resolveIssuerKey)
}

func (p *FixCmd) decodeUserJwtToken(tok string) (*jwt.UserClaims, error) {
	claims, err := p.decodeClaimToken(tok)
	if err != nil {
		return nil, err
	}
	uc, ok := claims.(*jwt.UserClaims)
	if !ok {
		return nil, errors.New("not user claim")
	}
	return uc, nil
}

func (p *FixCmd) LoadNKeys(ctx ActionCtx) (*store.Report, error) {
	r := store.NewReport(store.OK, "Find NKeys")

	var err error
	for _, fp := range p.in {
		fp, err = Expand(fp)
		if err != nil {
			r.AddWarning("error expanding %s: %v", fp, err)
			continue
		}
		err := filepath.Walk(fp, func(src string, info os.FileInfo, err error) error {
			if info == nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			ext := filepath.Ext(src)
			if ext == store.NKeyExtension {
				if err := p.LoadNKey(src); err != nil {
					addNKeyErr(r, err)
				}
			}

			return nil
		})
		if err != nil {
			return r, err
		}
	}
	return r, nil
}

func (p *FixCmd) LoadOperators(ctx ActionCtx) (*store.Report, error) {
	sr := store.NewReport(store.OK, "Find Operators")
	var err error
	for _, fp := range p.in {
		fp, err = Expand(fp)
		if err != nil {
			sr.AddWarning("error expanding %s: %v", fp, err)
			continue
		}
		err := filepath.Walk(fp, func(src string, info os.FileInfo, err error) error {
			if info == nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			ext := filepath.Ext(src)
			switch ext {
			case ".jwt":
				oc, tok, err := p.ReadOperatorJwt(src)
				if err != nil {
					sr.AddWarning("error loading %s: %v", src, err)
				}
				if oc != nil {
					or := store.NewReport(store.OK, "operator %s", oc.Subject)
					sr.Add(or)
					ot := p.Operators[oc.Subject]
					if ot == nil {
						ot = NewOT()
						p.Operators[oc.Subject] = ot
						ot.OC = *oc
						ot.Jwts[oc.Subject] = tok
						ot.Paths[oc.Subject] = src
						p.KeyToPrincipalKey[ot.OC.Subject] = ot.OC.Subject
						or.AddOK("loaded from %s", src)
					} else if oc.IssuedAt > ot.OC.IssuedAt {
						ot.OC = *oc
						ot.Jwts[oc.Subject] = tok
						ot.Paths[oc.Subject] = src
						or.AddOK("updated from %s", src)
					} else {
						or.AddOK("ignoring older config %s", src)
						return nil
					}
					for _, sk := range ot.OC.SigningKeys {
						p.KeyToPrincipalKey[sk] = ot.OC.Subject
						p.KeyToPrincipalKey[store.CanonicalKeyID(sk)] = ot.OC.Subject
					}
				}
			}
			return nil
		})
		if err != nil {
			return sr, err
		}
	}
	return sr, nil
}

func (p *FixCmd) LoadAccounts(ctx ActionCtx) (*store.Report, error) {
	sr := store.NewReport(store.OK, "Find Accounts")
	var err error
	for _, fp := range p.in {
		fp, err = Expand(fp)
		if err != nil {
			sr.AddWarning("error expanding %s: %v", fp, err)
			continue
		}
		err := filepath.Walk(fp, func(src string, info os.FileInfo, err error) error {
			if info == nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			ext := filepath.Ext(src)
			switch ext {
			case ".jwt":
				ac, tok, err := p.ReadAccountJwt(src)
				if err != nil {
					sr.AddWarning("error loading %s: %v", src, err)
				}
				if ac != nil {
					ar := store.NewReport(store.OK, "account %s", ac.Subject)
					sr.Add(ar)
					iss := p.KeyToPrincipalKey[ac.Issuer]
					ot := p.Operators[iss]
					if ot == nil {
						ar.AddWarning("operator %s was not found - ignoring account %s", ac.Issuer, src)
						return nil
					}
					oac := ot.Accounts[ac.Subject]
					if oac == nil {
						ot.Accounts[ac.Subject] = ac
						ot.Jwts[ac.Subject] = tok
						ot.Paths[ac.Subject] = src
						p.KeyToPrincipalKey[ac.Subject] = ac.Subject
						ar.AddOK("loaded from %s", src)
					} else if ac.IssuedAt > oac.IssuedAt {
						ot.Accounts[ac.Subject] = ac
						ot.Jwts[ac.Subject] = tok
						ot.Paths[ac.Subject] = src
						ar.AddOK("updated from %s", src)
					} else {
						ar.AddOK("ignoring older config %s", src)
						return nil
					}
					if pid := ac.PrincipalID(); pid != "" {
						p.KeyToPrincipalKey[pid] = ac.Subject
					}
					if ppk := ac.PrincipalPublicKey(); ppk != "" {
						p.KeyToPrincipalKey[ppk] = ac.Subject
					}
					for sk := range ac.SigningKeys {
						p.KeyToPrincipalKey[sk] = ac.Subject
						p.KeyToPrincipalKey[store.CanonicalKeyID(sk)] = ac.Subject
					}
				}
			}
			return nil
		})
		if err != nil {
			return sr, err
		}
	}
	return sr, nil
}

func (p *FixCmd) LoadUsers(ctx ActionCtx) (*store.Report, error) {
	sr := store.NewReport(store.OK, "Find Users")
	var err error
	for _, fp := range p.in {
		fp, err = Expand(fp)
		if err != nil {
			sr.AddWarning("error expanding %s: %v", fp, err)
			continue
		}
		err := filepath.Walk(fp, func(src string, info os.FileInfo, err error) error {
			if info == nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			ext := filepath.Ext(src)
			switch ext {
			case ".jwt":
				uc, tok, err := p.ReadUserJwt(src)
				if err != nil {
					sr.AddWarning("error loading %s: %v", src, err)
				}
				if uc == nil {
					return nil
				}
				r := p.loadUser(uc, tok, src)
				sr.Add(r)
			}
			return nil
		})
		if err != nil {
			return sr, err
		}
	}
	return sr, nil
}

func (p *FixCmd) loadUser(uc *jwt.UserClaims, tok string, src string) *store.Report {
	if uc != nil {
		r := store.NewReport(store.OK, "user %s", uc.Subject)
		iss := uc.Issuer
		if uc.IssuerAccount != "" {
			iss = uc.IssuerAccount
		}

		foundOne := false
		for _, ot := range p.Operators {
			if ot.Accounts[iss] != nil {
				foundOne = true
				users, ok := ot.ActToUsers[iss]
				if !ok {
					users = jwt.StringList{}
				}
				users.Add(uc.Subject)
				ot.ActToUsers[iss] = users

				var ouc *jwt.UserClaims
				if ot.Jwts[uc.Subject] != "" {
					ouc, _ = p.decodeUserJwtToken(ot.Jwts[uc.Subject])
				}
				if ouc == nil {
					ot.Jwts[uc.Subject] = tok
					ot.Paths[uc.Subject] = src
					p.KeyToPrincipalKey[uc.Subject] = uc.Subject
					r.AddOK("loaded from %s", src)
				} else if uc.IssuedAt > ouc.IssuedAt {
					ot.Jwts[uc.Subject] = tok
					ot.Paths[uc.Subject] = src
					r.AddOK("updated from %s", src)
				} else {
					r.AddOK("ignoring older config %s", src)
				}
			}
		}
		if !foundOne {
			r.AddWarning("account %s was not found - ignoring user %s", iss, src)
		}
		return r
	}
	return nil
}

func (p *FixCmd) LoadCreds(ctx ActionCtx) (*store.Report, error) {
	sr := store.NewReport(store.OK, "Find Creds")
	var err error
	for _, fp := range p.in {
		fp, err = Expand(fp)
		if err != nil {
			sr.AddWarning("error expanding %s: %v", fp, err)
			continue
		}
		err := filepath.Walk(fp, func(src string, info os.FileInfo, err error) error {
			if info == nil {
				return nil
			}
			if info.IsDir() {
				return nil
			}
			ext := filepath.Ext(src)
			switch ext {
			case store.CredsExtension:
				uc, tok, err := p.ReadUserJwt(src)
				if err != nil {
					sr.AddFromError(err)
				}
				if uc == nil {
					return nil
				}

				r := p.loadUser(uc, tok, src)
				sr.Add(r)

				if err := p.LoadNKey(src); err != nil {
					addNKeyErr(sr, err)
				}
			}
			return nil
		})
		if err != nil {
			return sr, err
		}
	}
	return sr, nil
}

func (p *FixCmd) loadFile(fp string) ([]byte, error) {
	fp, err := Expand(fp)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(fp)
}

func (p *FixCmd) loadJwt(fp string) (string, error) {
	d, err := p.loadFile(fp)
	if err != nil {
		return "", fmt.Errorf("error %#q: %v", fp, err)
	}
	tok, err := extractJWT(d)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(tok), nil
}

func (p *FixCmd) ReadOperatorJwt(fp string) (*jwt.OperatorClaims, string, error) {
	tok, err := p.loadJwt(fp)
	if err != nil {
		return nil, "", err
	}
	ut, err := jwt.ParseUnverified(tok)
	if err != nil {
		return nil, "", err
	}
	if ut.Type() != jwt.OperatorClaim {
		return nil, "", nil
	}
	claims, err := p.decodeClaimToken(tok)
	if err != nil {
		return nil, "", err
	}
	oc, ok := claims.(*jwt.OperatorClaims)
	if !ok {
		return nil, "", nil
	}
	return oc, tok, nil
}

func (p *FixCmd) ReadAccountJwt(fp string) (*jwt.AccountClaims, string, error) {
	tok, err := p.loadJwt(fp)
	if err != nil {
		return nil, "", err
	}
	ut, err := jwt.ParseUnverified(tok)
	if err != nil {
		return nil, "", err
	}
	if ut.Type() != jwt.AccountClaim {
		return nil, "", nil
	}
	claims, err := p.decodeClaimToken(tok)
	if err != nil {
		return nil, "", err
	}
	ac, ok := claims.(*jwt.AccountClaims)
	if !ok {
		return nil, "", nil
	}
	return ac, tok, nil
}

func (p *FixCmd) ReadUserJwt(fp string) (*jwt.UserClaims, string, error) {
	tok, err := p.loadJwt(fp)
	if err != nil {
		return nil, "", err
	}
	ut, err := jwt.ParseUnverified(tok)
	if err != nil {
		return nil, "", err
	}
	if ut.Type() != jwt.UserClaim {
		return nil, "", nil
	}
	uc, err := p.decodeUserJwtToken(tok)
	if err != nil {
		return nil, "", err
	}
	return uc, tok, nil
}

func (p *FixCmd) ReadGenericJwt(fp string) (*jwt.GenericClaims, error) {
	tok, err := p.loadJwt(fp)
	if err != nil {
		return nil, err
	}
	if _, err := p.decodeClaimToken(tok); err != nil {
		return nil, err
	}
	return store.GenericClaims(tok)
}

// errCurveKeySkipped is returned when a curve (xkey) seed is found under
// strict fips - deriving its public key requires X25519, which panics there
var errCurveKeySkipped = errors.New("curve keys (X25519) are not supported in FIPS mode")

// addNKeyErr reports a key load failure - skipped curve keys are only a
// warning, so the rest of the fix can proceed
func addNKeyErr(r *store.Report, err error) {
	if errors.Is(err, errCurveKeySkipped) {
		r.AddWarning("%v", err)
		return
	}
	r.AddFromError(err)
}

func (p *FixCmd) LoadNKey(fp string) error {
	d, err := p.loadFile(fp)
	if err != nil {
		return err
	}
	seed, err := nkeys.FindBlock(d, nkeys.BlockSeed)
	if err != nil {
		return fmt.Errorf("error parsing nkey %#q: %v", fp, err)
	}
	// the kind and algorithm are read without building the key, as an x25519
	// key can't be built under strict fips
	kind, alg, raw, err := nkeys.DecodeSeed(seed)
	clear(raw)
	if err != nil {
		return fmt.Errorf("error parsing nkey %#q: %v", fp, err)
	}
	switch kind {
	case nkeys.PrefixByteCurve:
		if alg == nkeys.AlgX25519 && fips.Enforced() {
			return fmt.Errorf("skipping nkey %#q: %w", fp, errCurveKeySkipped)
		}
	case nkeys.PrefixByteOperator, nkeys.PrefixByteAccount, nkeys.PrefixByteUser:
	default:
		return fmt.Errorf("error parsing nkey %#q: %w: unexpected %s seed", fp, nkeys.ErrInvalidNkeySeed, kind)
	}
	kp, err := nkeys.FromSeed(seed)
	if err != nil {
		return fmt.Errorf("error parsing nkey %#q: %v", fp, err)
	}

	id, err := kp.ID()
	if err != nil {
		return fmt.Errorf("error reading public key %#q: %v", fp, err)
	}
	sk, err := kp.Seed()
	if err != nil {
		return fmt.Errorf("error reading seed %#q: %v", fp, err)
	}
	p.Keys[id] = string(sk)
	return nil
}
