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
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/spf13/cobra"
)

func createRestoreCmd() *cobra.Command {
	var params RestoreParams
	cmd := &cobra.Command{
		Use:   "restore <backup.json>",
		Short: "Restore operators, accounts, users and keys from an nsc backup",
		Long: `Restore a backup written by 'nsc backup' into the current store directory and
keystore. By default both the store and the keys are restored; --no-keys
restores only the store and --keys-only only the keys.

Restore never merges: it refuses to restore an operator whose directory already
exists in the store directory, and never replaces a key file in the keystore.
Keys already in the keystore are left untouched. With --keys-only the operators
don't have to exist, so keystores can be merged before their stores.

Before writing anything the whole backup is checked: every seed against its ID,
every key reference against its JWT, and every JWT signature against the keys
of its parent. Problems that make the backup unusable always refuse. Problems
that leave it inconsistent - a bad signature, a JWT not signed by its parent,
key references that don't match, a bad or unreferenced seed - refuse unless
--allow-inconsistent is given; a bad seed is then skipped and its key left
offline. Keys that were offline when the backup was made are reported.`,
		Example: `nsc restore backup.json
nsc restore --operator O backup.json
nsc restore --keys-only backup.json
nsc restore --dry-run backup.json`,
		Args:         cobra.ExactArgs(1),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			params.file = args[0]
			return RunStoreLessAction(cmd, args, &params)
		},
	}
	cmd.Flags().StringVarP(&params.operator, "operator", "", "", "restore only the named operator, or with --keys-only only its keys")
	cmd.Flags().BoolVarP(&params.noKeys, "no-keys", "", false, "restore only the store")
	cmd.Flags().BoolVarP(&params.keysOnly, "keys-only", "", false, "restore only the keys")
	cmd.Flags().BoolVarP(&params.allowInconsistent, "allow-inconsistent", "", false, "restore even if the backup is inconsistent, skipping bad seeds")
	cmd.Flags().BoolVarP(&params.dryRun, "dry-run", "", false, "check the backup and show what would be restored without writing anything")
	return cmd
}

func init() {
	GetRootCmd().AddCommand(createRestoreCmd())
}

type RestoreParams struct {
	file              string
	operator          string
	noKeys            bool
	keysOnly          bool
	allowInconsistent bool
	dryRun            bool

	f *worldFile
	// operators is the selection to restore, resolved by Validate
	operators []worldOperator
}

func (p *RestoreParams) SetDefaults(_ ActionCtx) error {
	return nil
}

func (p *RestoreParams) PreInteractive(_ ActionCtx) error {
	return nil
}

func (p *RestoreParams) Load(_ ActionCtx) error {
	fp, err := Expand(p.file)
	if err != nil {
		return err
	}
	p.f, err = readWorldFile(fp)
	return err
}

func (p *RestoreParams) PostInteractive(_ ActionCtx) error {
	return nil
}

func (p *RestoreParams) Validate(_ ActionCtx) error {
	if p.noKeys && p.keysOnly {
		return errors.New("--no-keys and --keys-only are mutually exclusive")
	}
	if p.keysOnly && p.f.Keys == nil {
		return errors.New("--keys-only requires a backup with keys")
	}
	if p.operator == "" {
		p.operators = p.f.Store.Operators
		return nil
	}
	for _, o := range p.f.Store.Operators {
		if o.Name == p.operator || (o.Nsc != nil && o.Nsc.Dir == p.operator) {
			p.operators = []worldOperator{o}
			return nil
		}
	}
	return fmt.Errorf("operator %q is not in the backup", p.operator)
}

// operatorDir is where an operator is restored in the store directory
func operatorDir(o worldOperator) string {
	if o.Nsc != nil && o.Nsc.Dir != "" {
		return o.Nsc.Dir
	}
	return store.SafeName(o.Name)
}

// restorePlan is what a restore will write, worked out and checked before
// anything is written
type restorePlan struct {
	operators []worldOperator // operator directories to write; none for --keys-only
	keys      []nkeys.KeyPair // key files to add to the keystore
	present   int             // keys already in the keystore with the same seed
	creds     []credsFile     // creds files to add to the keystore
	credsHave int             // creds files already in the keystore, the same
	skipped   []string        // keys with a bad seed, left out
	owners    map[string][]string
	checks    *worldChecks
}

func (p *RestoreParams) Run(_ ActionCtx) (store.Status, error) {
	plan, err := p.plan()
	if err != nil {
		return nil, err
	}
	if !p.dryRun {
		if err := plan.apply(GetConfig().StoreRoot); err != nil {
			return nil, err
		}
	}
	return p.report(plan), nil
}

// plan checks the whole backup and the destination, and works out what to
// write. It writes nothing.
func (p *RestoreParams) plan() (*restorePlan, error) {
	cfg := GetConfig()
	ks := store.NewKeyStore("")
	c := &worldChecks{}
	st, keys := p.f.Store, p.f.Keys
	plan := &restorePlan{checks: c}

	// the whole backup is checked, whatever is selected, so a selection can't
	// hide a problem
	if err := checkDuplicates(st, keys); err != nil {
		c.fatalf("%v", err)
	}
	for _, o := range st.Operators {
		verifyWorldOperator(o, c)
	}
	var good map[string]nkeys.KeyPair
	good, plan.owners = checkSeeds(st, keys, c)
	// everything is written under the names in the jwts, as nsc itself does
	p.operators = properNames(p.operators, c)

	// the destination: restore never merges into an operator or replaces a key file
	if !p.keysOnly {
		for _, o := range p.operators {
			dir := filepath.Join(cfg.StoreRoot, operatorDir(o))
			if err := store.CheckOperatorDir(dir); err != nil {
				c.fatalf("%v", err)
			}
			if _, err := os.Lstat(dir); err == nil {
				c.fatalf("operator %q already exists in %#q - restore doesn't merge, use a different store directory",
					operatorDir(o), AbbrevHomePaths(cfg.StoreRoot))
			}
		}
		plan.operators = p.operators
	}
	if p.writesKeys() {
		for _, k := range keys.all() {
			if p.operator != "" && !slices.Contains(plan.owners[k.ID], p.operators[0].ID) {
				continue
			}
			kp, ok := good[k.ID]
			if !ok {
				plan.skipped = append(plan.skipped, k.ID)
				continue
			}
			existing, ok := c.keyFile(ks, k.ID)
			switch {
			case !ok:
			case existing == nil:
				plan.keys = append(plan.keys, kp)
			default:
				if seed, err := existing.Seed(); err != nil || string(seed) != k.Seed {
					c.fatalf("the keystore already has a different key file for %s", k.ID)
				} else {
					plan.present++
				}
			}
		}
	}
	if p.writesKeys() {
		plan.planCreds(p.operators, good, c)
	}
	if err := c.err(p.allowInconsistent); err != nil {
		return nil, err
	}
	return plan, nil
}

// properNames returns the operators with every name taken from its jwt: the
// names a backup records are what it found on disk, the jwt names are what
// nsc writes, and paths are only ever built from those. A name that differs
// is reported; one that isn't a valid path element, or that two entities
// would share, is refused.
func properNames(ops []worldOperator, c *worldChecks) []worldOperator {
	var out []worldOperator
	opNames := map[string]bool{}
	name := func(entity, recorded, claimed string, seen map[string]bool) (string, bool) {
		n := store.SafeName(claimed)
		if err := store.ValidName(n); err != nil {
			c.fatalf("%s: the name in its jwt (%q) can't be used: %v", entity, claimed, err)
			return "", false
		}
		// the store may be on a file system that ignores case
		if k := strings.ToLower(n); seen[k] {
			c.fatalf("%s: another entity is named %q in its jwt", entity, n)
			return "", false
		} else {
			seen[k] = true
		}
		if n != recorded {
			c.warnf("%s is written as %q, the name in its jwt", entity, n)
		}
		return n, true
	}
	for _, o := range ops {
		entity := "operator " + o.Name
		oc, _, err := parseUnverified[*jwt.OperatorClaims](o.JWT)
		if err != nil {
			continue // already reported
		}
		on, ok := name(entity, o.Name, oc.Name, opNames)
		if !ok {
			continue
		}
		o.Name = on
		if o.Nsc != nil {
			nsc := *o.Nsc
			nsc.Dir = on
			var meta map[string]any
			// rewritten only for a rename, so a restore reproduces the file
			if err := json.Unmarshal(nsc.Meta, &meta); err == nil && meta["name"] != on {
				meta["name"] = on
				if b, err := json.Marshal(meta); err == nil {
					nsc.Meta = b
				}
			}
			o.Nsc = &nsc
		}
		accounts := make([]worldAccount, 0, len(o.Accounts))
		acctNames := map[string]bool{}
		for _, a := range o.Accounts {
			entity := fmt.Sprintf("account %s/%s", on, a.Name)
			ac, _, err := parseUnverified[*jwt.AccountClaims](a.JWT)
			if err != nil {
				continue
			}
			an, ok := name(entity, a.Name, ac.Name, acctNames)
			if !ok {
				continue
			}
			a.Name = an
			users := make([]worldUser, 0, len(a.Users))
			userNames := map[string]bool{}
			for _, u := range a.Users {
				entity := fmt.Sprintf("user %s/%s/%s", on, an, u.Name)
				uc, _, err := parseUnverified[*jwt.UserClaims](u.JWT)
				if err != nil {
					continue
				}
				if un, ok := name(entity, u.Name, uc.Name, userNames); ok {
					u.Name = un
					users = append(users, u)
				}
			}
			a.Users = users
			accounts = append(accounts, a)
		}
		o.Accounts = accounts
		out = append(out, o)
	}
	return out
}

type credsFile struct {
	path string
	data []byte
}

// planCreds adds a creds file for every user whose seed is restored; an
// existing creds file that differs is never replaced
func (plan *restorePlan) planCreds(ops []worldOperator, good map[string]nkeys.KeyPair, c *worldChecks) {
	for _, o := range ops {
		ks := store.NewKeyStore(o.Name)
		for _, a := range o.Accounts {
			for _, u := range a.Users {
				i := slices.IndexFunc(u.Keys, func(r worldKeyRef) bool { return r.Role == roleIdentity })
				if i < 0 || good[u.Keys[i].ID] == nil {
					continue
				}
				seed, err := good[u.Keys[i].ID].Seed()
				if err != nil {
					continue
				}
				data, err := jwt.FormatUserConfig(u.JWT, seed)
				if err != nil {
					c.fatalf("can't make the creds file for user %s/%s/%s", o.Name, a.Name, u.Name)
					continue
				}
				fp := ks.CalcUserCredsPath(a.Name, u.Name)
				// the creds file itself is never written through a link, which
				// could put the seed outside the keystore; linked directories
				// above it are fine
				if err := refuseSymlink(fp); err != nil {
					c.fatalf("creds file for %s/%s/%s: %v", o.Name, a.Name, u.Name, err)
					continue
				}
				switch existing, err := os.ReadFile(fp); {
				case os.IsNotExist(err):
					plan.creds = append(plan.creds, credsFile{fp, data})
				case err == nil && bytes.Equal(existing, data):
					plan.credsHave++
				default:
					c.fatalf("the keystore already has a different creds file for %s/%s/%s", o.Name, a.Name, u.Name)
				}
			}
		}
	}
}

// apply writes what the plan holds
func (plan *restorePlan) apply(storeRoot string) error {
	for _, o := range plan.operators {
		if err := writeWorldOperator(storeRoot, o); err != nil {
			return err
		}
	}
	ks := store.NewKeyStore("")
	for _, kp := range plan.keys {
		if _, err := ks.Store(kp); err != nil {
			return err
		}
	}
	for _, f := range plan.creds {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o700); err != nil {
			return err
		}
		// exclusive create: nothing, not even a link, may have appeared
		// at the path since it was checked
		fh, err := os.OpenFile(f.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		_, err = fh.Write(f.data)
		if cerr := fh.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *RestoreParams) writesKeys() bool {
	return !p.noKeys && p.f.Keys != nil
}

func (p *RestoreParams) report(plan *restorePlan) *store.Report {
	cfg := GetConfig()
	r := store.NewDetailedReport(true)
	keys := p.f.Keys
	writeStore := !p.keysOnly
	verb := "restored"
	if p.dryRun {
		verb = "would restore"
	}
	for _, o := range plan.operators {
		r.AddOK("%s operator %q with %d account(s) and %d user(s)", verb, o.Name, len(o.Accounts), countUsers(o))
	}
	if p.writesKeys() {
		r.AddOK("%s %d key(s), %d already in the keystore", verb, len(plan.keys), plan.present)
		r.AddOK("%s %d creds file(s), %d already in the keystore", verb, len(plan.creds), plan.credsHave)
	}
	if p.keysOnly {
		if ops := keyOperators(keys, plan.owners, p.operators); len(ops) > 0 {
			r.AddOK("the keys belong to operator(s) %s", strings.Join(ops, ", "))
		}
	}
	plan.checks.report(r)
	for _, id := range plan.skipped {
		r.AddWarning("key %s has a bad seed and was not restored - it is offline", id)
	}
	if writeStore {
		omitted := 0
		walkRefs(&worldStore{Operators: p.operators}, func(kind, name string, ref worldKeyRef) {
			switch {
			case ref.Availability == availabilityOmitted:
				omitted++
			case ref.Availability != "":
				r.AddWarning("%s %s %s key %s is %s and not in the backup: %s - if you have it, add it with nsc import keys",
					kind, name, ref.Role, ref.ID, ref.Availability, ref.Impact)
			}
		})
		switch {
		case omitted > 0:
			r.AddWarning("keys were omitted by request when the backup was made - %d key reference(s) need their keys imported before the store can sign", omitted)
		case p.noKeys && keys != nil:
			r.AddOK("keys not restored (--no-keys)")
		}
	}
	if !p.dryRun && writeStore && len(p.operators) > 0 && cfg.Operator == "" {
		r.AddOK("select the operator with `nsc env -o %s`", p.operators[0].Name)
	}
	return r
}

// checkSeeds checks the keys section against itself and the store: every seed
// must match its id and alg, every seed must be referenced, and every reference
// not marked unavailable must have a seed. It returns the seeds that are good.
func checkSeeds(st *worldStore, keys *worldKeys, c *worldChecks) (map[string]nkeys.KeyPair, map[string][]string) {
	good := map[string]nkeys.KeyPair{}
	// which operators reference each key comes from the store, not from what
	// the keys say about themselves
	owners := map[string][]string{}
	for i := range st.Operators {
		o := &st.Operators[i]
		forEachRefs(o, func(_, _ string, refs []worldKeyRef, _ bool) {
			for _, r := range refs {
				if !slices.Contains(owners[r.ID], o.ID) {
					owners[r.ID] = append(owners[r.ID], o.ID)
				}
			}
		})
	}
	if keys == nil {
		return good, owners
	}
	inFile := map[string]bool{}
	for _, k := range keys.all() {
		inFile[k.ID] = true
		kp, err := checkSeed(k)
		if err != nil {
			c.inconsistent(issueInvalidSeed, "key "+k.ID, "%v", err)
			continue
		}
		good[k.ID] = kp
	}
	refd := map[string]bool{}
	walkRefs(st, func(kind, name string, ref worldKeyRef) {
		refd[ref.ID] = true
		if ref.Availability == "" && !inFile[ref.ID] {
			c.inconsistent(issueMissingSeed, kind+" "+name, "%s key %s has no seed in the backup", ref.Role, ref.ID)
		}
	})
	for _, k := range keys.Keys {
		if !refd[k.ID] {
			c.inconsistent(issueUnreferencedKey, "key "+k.ID, "isn't referenced by the store")
			continue
		}
		listed, want := slices.Sorted(slices.Values(k.Operators)), slices.Sorted(slices.Values(owners[k.ID]))
		if !slices.Equal(listed, want) {
			c.inconsistent(issueMeta, "key "+k.ID, "lists operators %v, but the store references it from %v", listed, want)
		}
	}
	return good, owners
}

// keyOperators names the selected operators that have keys in the backup
func keyOperators(keys *worldKeys, owners map[string][]string, selected []worldOperator) []string {
	has := map[string]bool{}
	for _, k := range keys.all() {
		for _, id := range owners[k.ID] {
			has[id] = true
		}
	}
	var ops []string
	for _, o := range selected {
		if has[o.ID] {
			ops = append(ops, o.Name)
		}
	}
	sort.Strings(ops)
	return ops
}

func checkSeed(k worldKey) (nkeys.KeyPair, error) {
	kp, err := nkeys.FromSeed([]byte(k.Seed))
	if err != nil {
		return nil, fmt.Errorf("invalid seed for key %s: %w", k.ID, err)
	}
	id, err := kp.ID()
	if err != nil {
		return nil, err
	}
	if id != k.ID {
		return nil, fmt.Errorf("seed for key %s doesn't match its id (%s)", k.ID, id)
	}
	if alg := kp.Algorithm().String(); alg != k.Alg {
		return nil, fmt.Errorf("key %s is %s, not %s", k.ID, alg, k.Alg)
	}
	return kp, nil
}

// walkRefs visits every key reference in the store
func walkRefs(st *worldStore, fn func(kind, name string, ref worldKeyRef)) {
	for i := range st.Operators {
		forEachRefs(&st.Operators[i], func(kind, name string, refs []worldKeyRef, _ bool) {
			for _, ref := range refs {
				fn(kind, name, ref)
			}
		})
	}
}

// forEachRefs calls fn with the key references of an operator, each of its
// accounts and each of their users, which fn may change
func forEachRefs(o *worldOperator, fn func(kind, name string, refs []worldKeyRef, strict bool)) {
	fn("operator", o.Name, o.Keys, o.StrictSigningKeys)
	for ai := range o.Accounts {
		a := &o.Accounts[ai]
		fn("account", a.Name, a.Keys, a.StrictSigningKeys || o.StrictSigningKeys)
		for ui := range a.Users {
			fn("user", a.Name+"/"+a.Users[ui].Name, a.Users[ui].Keys, false)
		}
	}
}

// sameRefs reports whether the references written in the store match the ones derived from the jwt
func sameRefs(got []worldKeyRef, want []worldKeyRef) bool {
	key := func(r worldKeyRef) string { return r.Role + " " + r.ID + " " + r.Alg }
	var g, w []string
	for _, r := range got {
		g = append(g, key(r))
	}
	for _, r := range want {
		w = append(w, key(r))
	}
	sort.Strings(g)
	sort.Strings(w)
	return slices.Equal(g, w)
}

// verifyJWT checks a token's signature with its parent's keys; its type was
// already checked when it was parsed. It reports whether the signature verified.
// An issuer that isn't a key of the parent is a warning, not an inconsistency:
// an account signed by a foreign operator (import account, migrate) is legitimate.
func verifyJWT(c *worldChecks, entity string, ut *jwt.UnverifiedToken, resolve jwt.KeyResolver, parent string) bool {
	if _, err := ut.Verify(resolve); err != nil {
		if errors.Is(err, jwt.ErrIssuerKeyRequired) {
			// a post-quantum jwt names its issuer by id only, so it can't be
			// verified without a key of the parent; the same state as an
			// ed25519 one its parent didn't sign
			c.inconsistent(issueIssuer, entity, "issuer %s is not a key of %s", ut.Issuer(), parent)
		} else {
			c.inconsistent(issueSignature, entity, "%v", err)
		}
		return false
	}
	return true
}

// verifyWorldOperator checks an operator the way restore will: names, key
// references against the jwts, and signatures against the parent's keys.
// Backup runs it too, so it can't write a backup that restore rejects.
func verifyWorldOperator(o worldOperator, c *worldChecks) {
	entity := "operator " + o.Name
	// the name, the directory and the meta name all build paths
	if !validName(o.Name) {
		c.fatalf("invalid operator name %q in backup", o.Name)
		return
	}
	if !validName(operatorDir(o)) {
		c.fatalf("%s: invalid directory name %q", entity, operatorDir(o))
		return
	}
	if o.Nsc != nil {
		var meta store.Info
		if err := json.Unmarshal(o.Nsc.Meta, &meta); err != nil {
			c.fatalf("%s: invalid nsc meta: %v", entity, err)
			return
		}
		if meta.Name != o.Name {
			c.fatalf("%s: nsc meta names operator %q", entity, meta.Name)
			return
		}
	}
	oc, out, err := parseUnverified[*jwt.OperatorClaims](o.JWT)
	if err != nil {
		c.fatalf("%s: can't decode its jwt: %v", entity, err)
		return
	}
	if oc.Subject != o.ID || !sameRefs(o.Keys, operatorKeyRefs(oc)) {
		c.inconsistent(issueKeyRefs, entity, "id or key references don't match its jwt")
	}
	verifyJWT(c, entity, out, oc.ResolveKey, entity)
	for _, a := range o.Accounts {
		entity := fmt.Sprintf("account %s/%s", o.Name, a.Name)
		if !validName(a.Name) {
			c.fatalf("invalid account name %q in backup", a.Name)
			continue
		}
		ac, aut, err := parseUnverified[*jwt.AccountClaims](a.JWT)
		if err != nil {
			c.fatalf("%s: can't decode its jwt: %v", entity, err)
			continue
		}
		if ac.Subject != a.ID || !sameRefs(a.Keys, accountKeyRefs(ac)) {
			c.inconsistent(issueKeyRefs, entity, "id or key references don't match its jwt")
		}
		if verifyJWT(c, entity, aut, oc.ResolveKey, "operator "+o.Name) && !oc.DidSign(ac) {
			c.inconsistent(issueIssuer, entity, "not signed by a key of operator %s", o.Name)
		}
		for _, u := range a.Users {
			entity := fmt.Sprintf("user %s/%s/%s", o.Name, a.Name, u.Name)
			if !validName(u.Name) {
				c.fatalf("invalid user name %q in backup", u.Name)
				continue
			}
			uc, uut, err := parseUnverified[*jwt.UserClaims](u.JWT)
			if err != nil {
				c.fatalf("%s: can't decode its jwt: %v", entity, err)
				continue
			}
			if uc.Subject != u.ID || !sameRefs(u.Keys, userKeyRefs(uc)) {
				c.inconsistent(issueKeyRefs, entity, "id or key references don't match its jwt")
			}
			// the same rule as nsc validate: under a strict operator, users must be signed by a signing key
			if verifyJWT(c, entity, uut, ac.ResolveKey, "account "+a.Name) && !ac.DidSignWithStrict(uc, oc.StrictSigningKeyUsage) {
				c.inconsistent(issueIssuer, entity, "not signed by a key of account %s", a.Name)
			}
			if uc.IssuerAccount != "" && uc.IssuerAccount != ac.Subject {
				c.inconsistent(issueIssuer, entity, "issued for account %s, not %s", uc.IssuerAccount, a.Name)
			}
		}
	}
}

func writeWorldOperator(storeRoot string, o worldOperator) error {
	dir := filepath.Join(storeRoot, operatorDir(o))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	var meta []byte
	if o.Nsc != nil {
		var b bytes.Buffer
		if err := json.Compact(&b, o.Nsc.Meta); err != nil {
			return err
		}
		meta = b.Bytes()
	} else {
		var err error
		meta, err = json.Marshal(store.Info{Name: o.Name, Kind: jwt.OperatorClaim, Version: store.Version})
		if err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(dir, store.NSCFile), meta, 0600); err != nil {
		return err
	}
	s, err := store.LoadStore(dir)
	if err != nil {
		return err
	}
	if err := s.Write([]byte(o.JWT), store.JwtName(s.GetName())); err != nil {
		return err
	}
	for _, a := range o.Accounts {
		if err := s.Write([]byte(a.JWT), store.Accounts, a.Name, store.JwtName(a.Name)); err != nil {
			return err
		}
		for _, u := range a.Users {
			if err := s.Write([]byte(u.JWT), store.Accounts, a.Name, store.Users, store.JwtName(u.Name)); err != nil {
				return err
			}
		}
	}
	return nil
}
