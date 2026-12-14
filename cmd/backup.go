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
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
	"github.com/nats-io/nuid"
	"github.com/spf13/cobra"
)

func createBackupCmd() *cobra.Command {
	var params BackupParams
	cmd := &cobra.Command{
		Use:   "backup",
		Short: "Back up operators, accounts, users and their keys to a JSON file",
		Long: `Back up the JWTs and keys of the current operator (or the operator named
with --operator, or every operator with --all) to one file, so they can be
restored with 'nsc restore'. The file is written 0600: <output>, or
<output>.json when it doesn't end in .json.

--no-keys leaves every seed out of the file, recording the keys as omitted by
request. The keystore is still checked.

Before writing anything the store and keystore are checked the way restore
checks a backup. A keystore file that can't be read, or holds a key other than
the one it is named for, always refuses: each one is listed, with the commands
to move it aside. Problems that leave the store inconsistent - a bad signature,
a JWT not signed by its parent, key references that don't match - refuse
unless --allow-inconsistent is given; they are then listed in the backup.

A key referenced by the JWTs that is not in the keystore is reported and
recorded as offline (or managed, when an account server holds it). Recovering
from a key that is gone is done by reissuing the operator or account that owns
it.

--not-referenced (requires --all) also backs up keystore keys that no operator
in the current store directory references. A keystore can be shared by several
store directories, so such keys may still be in use elsewhere.`,
		Example: `nsc backup -o backup
nsc backup --operator O -o o-backup.json
nsc backup --no-keys -o store-only
nsc backup --all --not-referenced -o everything`,
		Args:         MaxArgs(0),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			return RunStoreLessAction(cmd, args, &params)
		},
	}
	cmd.Flags().StringVarP(&params.output, "output", "o", "", "output file; .json is added when it doesn't end in .json")
	cmd.Flags().StringVarP(&params.operator, "operator", "", "", "operator to back up (default is the current operator)")
	cmd.Flags().BoolVarP(&params.all, "all", "A", false, "back up all operators in the store directory")
	cmd.Flags().BoolVarP(&params.noKeys, "no-keys", "", false, "leave every seed out of the backup")
	cmd.Flags().BoolVarP(&params.notReferenced, "not-referenced", "", false, "include keystore keys not referenced by any operator in the store directory (requires --all)")
	cmd.Flags().BoolVarP(&params.recoverCreds, "recover-from-creds", "", false, "back up users missing from the store and seeds missing from the keystore from their creds files")
	cmd.Flags().BoolVarP(&params.allowInconsistent, "allow-inconsistent", "", false, "back up even if the store is inconsistent, listing the problems in the backup")
	cmd.Flags().BoolVarP(&params.force, "force", "F", false, "overwrite an existing output file")
	return cmd
}

func init() {
	GetRootCmd().AddCommand(createBackupCmd())
}

type BackupParams struct {
	output            string
	operator          string
	all               bool
	noKeys            bool
	notReferenced     bool
	recoverCreds      bool
	allowInconsistent bool
	force             bool
}

func (p *BackupParams) SetDefaults(_ ActionCtx) error {
	return nil
}

func (p *BackupParams) PreInteractive(_ ActionCtx) error {
	return nil
}

func (p *BackupParams) Load(_ ActionCtx) error {
	return nil
}

func (p *BackupParams) PostInteractive(_ ActionCtx) error {
	return nil
}

func (p *BackupParams) Validate(_ ActionCtx) error {
	if p.output == "" {
		return errors.New("--output is required")
	}
	if p.all && p.operator != "" {
		return errors.New("--all and --operator are mutually exclusive")
	}
	if p.notReferenced && p.noKeys {
		return errors.New("--not-referenced exports keys - it can't be used with --no-keys")
	}
	if p.notReferenced && !p.all {
		return errors.New("--not-referenced requires --all")
	}
	return nil
}

// backupPath is the file the backup writes
func (p *BackupParams) backupPath() string {
	if strings.HasSuffix(p.output, ".json") {
		return p.output
	}
	return p.output + ".json"
}

func (p *BackupParams) Run(_ ActionCtx) (store.Status, error) {
	cfg := GetConfig()
	var err error
	p.output, err = Expand(p.output)
	if err != nil {
		return nil, err
	}

	var dirs []string
	switch {
	case p.all:
		dirs = cfg.ListOperators()
	case p.operator != "":
		dirs = []string{p.operator}
	default:
		if cfg.Operator == "" {
			return nil, errors.New("no current operator - specify --operator or --all")
		}
		dirs = []string{cfg.Operator}
	}
	if len(dirs) == 0 {
		return nil, fmt.Errorf("no operators found in %#q", cfg.StoreRoot)
	}

	c := &worldChecks{}
	st := &worldStore{
		Context: worldContext{Operator: cfg.Operator, Account: cfg.Account},
	}
	for _, d := range dirs {
		o, err := collectOperator(&cfg.ContextConfig, d, c)
		if err != nil {
			return nil, err
		}
		st.Operators = append(st.Operators, *o)
	}
	sort.SliceStable(st.Operators, func(i, j int) bool {
		if st.Operators[i].Name != st.Operators[j].Name {
			return st.Operators[i].Name < st.Operators[j].Name
		}
		return st.Operators[i].ID < st.Operators[j].ID
	})

	// check everything before writing anything: the store the way restore
	// will, and every keystore file the backup reads, even with --no-keys
	credsSeeds := collectCreds(st, c, p.recoverCreds)
	for _, o := range st.Operators {
		verifyWorldOperator(o, c)
	}
	// each keystore file is read and parsed once; a nil entry is a key
	// without a seed in the keystore (offline)
	ks := store.NewKeyStore("")
	seeds := map[string]*worldKey{}
	seedOf := func(id string) *worldKey {
		if k, ok := seeds[id]; ok {
			return k
		}
		var k *worldKey
		kp, ok := c.keyFile(ks, id)
		if cs, found := credsSeeds[id]; ok && kp == nil && found {
			// no key file, but a creds file holds the seed
			if p.recoverCreds {
				kp = cs.kp
			} else if !p.noKeys {
				c.warnf("the seed for user %s is only in its creds file - use --recover-from-creds to back it up", cs.entity)
			}
		}
		if ok && kp != nil {
			var err error
			if k, err = newWorldKey(id, kp); err != nil {
				c.badFiles = append(c.badFiles, badKeyFile{store.GetKeyPath(id), fmt.Sprintf("can't be used: %v", err)})
			}
		}
		seeds[id] = k
		return k
	}
	refd := map[string]bool{}
	walkRefs(st, func(_, _ string, ref worldKeyRef) {
		refd[ref.ID] = true
		seedOf(ref.ID)
	})
	var unreferenced []*worldKey
	if p.notReferenced {
		all, err := ks.AllKeys()
		if err != nil {
			return nil, fmt.Errorf("error reading keystore: %w", err)
		}
		sort.Strings(all)
		for _, id := range all {
			if k := seedOf(id); !refd[id] && k != nil {
				unreferenced = append(unreferenced, k)
			}
		}
	}
	path := p.backupPath()
	if !p.force {
		if _, err := os.Lstat(path); err == nil {
			c.fatalf("%#q already exists - specify --force to overwrite", path)
		}
	}
	if err := refuseSymlink(path); err != nil {
		c.fatalf("%v", err)
	}
	if err := c.err(p.allowInconsistent); err != nil {
		return nil, err
	}

	f := worldFile{
		Type:            worldType,
		ID:              nuid.Next(),
		Revision:        1,
		Created:         time.Now().UTC().Truncate(time.Second),
		Generator:       worldGenerator{Tool: "nsc", Version: GetRootCmd().Version},
		Contains:        []string{sectionStore},
		Inconsistencies: c.issues,
		Store:           st,
	}
	r := store.NewDetailedReport(true)
	var offline []string
	if p.noKeys {
		for oi := range st.Operators {
			forEachRefs(&st.Operators[oi], func(_, _ string, refs []worldKeyRef, _ bool) {
				for i := range refs {
					refs[i].Availability = availabilityOmitted
				}
			})
		}
	} else {
		keys := &worldKeys{Encryption: encryptionNone, Keys: []worldKey{}}
		backedUp := map[string]*worldKey{}
		for oi := range st.Operators {
			o := &st.Operators[oi]
			managed := o.Nsc != nil && o.Nsc.Managed
			forEachRefs(o, func(kind, name string, refs []worldKeyRef, strict bool) {
				signers := 0
				for _, r := range refs {
					if r.Role != roleIdentity && r.Role != roleXKey && seeds[r.ID] != nil {
						signers++
					}
				}
				for i := range refs {
					r := &refs[i]
					k := seeds[r.ID]
					if k == nil {
						r.Availability = availabilityOffline
						if managed && kind == "operator" {
							r.Availability = availabilityManaged
						}
						r.Impact = keyImpact(kind, name, *r, strict, signers)
						offline = append(offline, fmt.Sprintf("%s  %s %s %s key (%s): %s", r.ID, kind, name, r.Role, r.Availability, r.Impact))
						continue
					}
					backedUp[r.ID] = k
					if !slices.Contains(k.Operators, o.ID) {
						k.Operators = append(k.Operators, o.ID)
					}
				}
			})
		}
		for _, k := range backedUp {
			sort.Strings(k.Operators)
			keys.Keys = append(keys.Keys, *k)
		}
		sort.Slice(keys.Keys, func(i, j int) bool { return keys.Keys[i].ID < keys.Keys[j].ID })
		if p.notReferenced {
			keys.NotReferencedScope = AbbrevHomePaths(cfg.StoreRoot)
			for _, k := range unreferenced {
				keys.NotReferenced = append(keys.NotReferenced, *k)
			}
		}
		f.Contains = append(f.Contains, sectionKeys)
		f.Keys = keys
	}

	if err := writeWorldFile(path, &f); err != nil {
		return nil, err
	}
	r.AddOK("wrote %s", AbbrevHomePaths(path))
	na, nu := 0, 0
	for _, o := range st.Operators {
		na += len(o.Accounts)
		nu += countUsers(o)
	}
	if f.Keys == nil {
		r.AddOK("backed up %d operator(s), %d account(s), %d user(s); keys omitted by request", len(st.Operators), na, nu)
	} else {
		r.AddOK("backed up %d operator(s), %d account(s), %d user(s), %d key(s)", len(st.Operators), na, nu, len(f.Keys.Keys))
		if len(f.Keys.NotReferenced) > 0 {
			r.AddWarning("included %d key(s) not referenced by operators in %s - they may be used by other stores sharing the keystore",
				len(f.Keys.NotReferenced), AbbrevHomePaths(cfg.StoreRoot))
		}
	}
	c.report(r)
	for _, o := range offline {
		r.AddWarning("offline, not backed up: %s", o)
	}
	return r, nil
}

// readCredsDir lists a creds directory. A directory that isn't there just
// means no creds; anything else, a dangling link in it or above it included,
// could hide users or seeds, so it refuses.
func (c *worldChecks) readCredsDir(dir string) []os.DirEntry {
	entries, err := os.ReadDir(dir)
	if err == nil {
		return entries
	}
	if os.IsNotExist(err) {
		link := danglingLink(dir)
		if link == "" {
			return nil
		}
		err = fmt.Errorf("%s is a link to something that doesn't exist", AbbrevHomePaths(link))
	}
	c.fatalf("can't read the creds directory %s: %v", AbbrevHomePaths(dir), err)
	return nil
}

// danglingLink returns the broken link that makes p unreachable: the nearest
// existing ancestor of p (or p itself) when it is a link whose target doesn't
// exist. It returns "" when p is simply absent.
func danglingLink(p string) string {
	for {
		if info, err := os.Lstat(p); err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				if _, err := os.Stat(p); err != nil {
					return p
				}
			}
			return ""
		}
		parent := filepath.Dir(p)
		if parent == p {
			return ""
		}
		p = parent
	}
}

type credsSeed struct {
	kp     nkeys.KeyPair
	entity string
}

// collectCreds reads and checks the creds files of the operators being backed
// up. A creds file that can't be read or holds a seed that isn't its user's is
// a bad keystore file. With recover, a user the store doesn't have is added to
// its account marked as from creds; without it, that is only reported. It
// returns the seeds of the users backed up, by id, for when a key file is
// missing.
func collectCreds(st *worldStore, c *worldChecks, recover bool) map[string]credsSeed {
	seeds := map[string]credsSeed{}
	for oi := range st.Operators {
		o := &st.Operators[oi]
		ks := store.NewKeyStore(o.Name)
		accounts := c.readCredsDir(filepath.Join(store.GetKeysDir(), store.CredsDir, o.Name))
		for _, ad := range accounts {
			// restore allows a linked account creds directory, so follow it
			if ad.Type()&os.ModeSymlink != 0 {
				lp := filepath.Join(store.GetKeysDir(), store.CredsDir, o.Name, ad.Name())
				info, err := os.Stat(lp)
				if err != nil {
					c.fatalf("can't read the creds directory %s: %v", AbbrevHomePaths(lp), err)
					continue
				}
				if !info.IsDir() {
					continue
				}
			} else if !ad.IsDir() {
				continue
			}
			ai := slices.IndexFunc(o.Accounts, func(a worldAccount) bool { return a.Name == ad.Name() })
			files := c.readCredsDir(ks.CalcAccountCredsDir(ad.Name()))
			for _, f := range files {
				un, ok := strings.CutSuffix(f.Name(), store.CredsExtension)
				if !ok || f.IsDir() {
					continue
				}
				fp := ks.CalcUserCredsPath(ad.Name(), un)
				entity := fmt.Sprintf("%s/%s/%s", o.Name, ad.Name(), un)
				if ai < 0 {
					c.warnf("creds file %s is for account %q, which isn't in the store - not backed up", AbbrevHomePaths(fp), ad.Name())
					continue
				}
				acct := &o.Accounts[ai]
				// parse errors aren't shown: a creds file holds a seed
				d, err := os.ReadFile(fp)
				if err != nil {
					c.badFiles = append(c.badFiles, badKeyFile{fp, "can't be read"})
					continue
				}
				token, err := jwt.ParseDecoratedJWT(d)
				var uc *jwt.UserClaims
				if err == nil {
					uc, _, err = parseUnverified[*jwt.UserClaims](token)
				}
				var kp nkeys.KeyPair
				if err == nil {
					kp, err = store.ExtractSeed(string(d))
				}
				if err != nil {
					c.badFiles = append(c.badFiles, badKeyFile{fp, "isn't a valid creds file"})
					continue
				}
				id := store.CanonicalKeyID(uc.Subject)
				if kid, err := kp.ID(); err != nil || kid != id {
					c.badFiles = append(c.badFiles, badKeyFile{fp, "holds a seed that isn't its user's"})
					continue
				}
				i := slices.IndexFunc(acct.Users, func(u worldUser) bool { return u.Name == un })
				switch {
				case i < 0 && !recover:
					c.warnf("user %s isn't in the store, only in its creds file - use --recover-from-creds to back it up", entity)
					continue
				case i < 0:
					acct.Users = append(acct.Users, worldUser{
						worldClaimInfo: claimInfo(un, &uc.ClaimsData),
						IssuerAccount:  uc.IssuerAccount,
						JWT:            token,
						Keys:           userKeyRefs(uc),
						FromCreds:      true,
					})
					slices.SortStableFunc(acct.Users, func(a, b worldUser) int { return strings.Compare(a.Name, b.Name) })
					c.warnf("user %s isn't in the store - recovered from its creds file", entity)
				case acct.Users[i].JWT != token:
					c.warnf("creds file for user %s is stale - the store has a different jwt, which is backed up", entity)
					if acct.Users[i].ID != uc.Subject {
						continue
					}
				}
				seeds[id] = credsSeed{kp, entity}
			}
		}
	}
	return seeds
}

func collectOperator(cfg *ContextConfig, dir string, c *worldChecks) (*worldOperator, error) {
	s, err := cfg.LoadStore(dir)
	if err != nil {
		return nil, fmt.Errorf("error loading operator %q: %w", dir, err)
	}
	meta, err := s.Read(store.NSCFile)
	if err != nil {
		return nil, err
	}
	if !json.Valid(meta) {
		return nil, fmt.Errorf("operator %q: %s is not valid json", dir, store.NSCFile)
	}
	d, err := s.ReadRawOperatorClaim()
	if err != nil {
		return nil, err
	}
	oc, _, err := parseUnverified[*jwt.OperatorClaims](string(d))
	if err != nil {
		return nil, fmt.Errorf("error decoding operator %q jwt: %w", dir, err)
	}
	// nsc names every file after the name in its jwt; one that doesn't
	// match was renamed or copied by hand
	misnamed := func(fp, kind, name, claimed string) {
		if store.SafeName(claimed) != name {
			c.layout = append(c.layout, badKeyFile{fp, fmt.Sprintf("holds %s %q - the file name must match the name in its jwt", kind, claimed)})
		}
	}
	misnamed(s.Resolve(store.JwtName(s.GetName())), "operator", s.GetName(), oc.Name)
	expected := map[string]bool{s.Resolve(store.NSCFile): true, s.Resolve(store.JwtName(s.GetName())): true}
	o := &worldOperator{
		worldClaimInfo:    claimInfo(s.GetName(), &oc.ClaimsData),
		StrictSigningKeys: oc.StrictSigningKeyUsage,
		SystemAccount:     oc.SystemAccount,
		JWT:               strings.TrimSpace(string(d)),
		Keys:              operatorKeyRefs(oc),
		Nsc:               &worldNsc{Dir: dir, Managed: s.IsManaged(), Meta: json.RawMessage(meta)},
		Accounts:          []worldAccount{},
	}

	accounts, err := s.ListSubContainers(store.Accounts)
	if err != nil {
		return nil, err
	}
	sort.Strings(accounts)
	for _, an := range accounts {
		d, err := s.ReadRawAccountClaim(an)
		if err != nil {
			return nil, err
		}
		ac, _, err := parseUnverified[*jwt.AccountClaims](string(d))
		if err != nil {
			return nil, fmt.Errorf("error decoding account %q jwt: %w", an, err)
		}
		afp := s.Resolve(store.Accounts, an, store.JwtName(an))
		expected[afp] = true
		misnamed(afp, "account", an, ac.Name)
		a := worldAccount{
			worldClaimInfo:    claimInfo(an, &ac.ClaimsData),
			SystemAccount:     oc.SystemAccount != "" && oc.SystemAccount == ac.Subject,
			StrictSigningKeys: ac.StrictSigningKeyUsage,
			JWT:               strings.TrimSpace(string(d)),
			Keys:              accountKeyRefs(ac),
			Users:             []worldUser{},
		}
		users, err := s.ListEntries(store.Accounts, an, store.Users)
		if err != nil {
			return nil, err
		}
		sort.Strings(users)
		for _, un := range users {
			d, err := s.ReadRawUserClaim(an, un)
			if err != nil {
				return nil, err
			}
			uc, _, err := parseUnverified[*jwt.UserClaims](string(d))
			if err != nil {
				return nil, fmt.Errorf("error decoding user %q in account %q jwt: %w", un, an, err)
			}
			ufp := s.Resolve(store.Accounts, an, store.Users, store.JwtName(un))
			expected[ufp] = true
			misnamed(ufp, "user", un, uc.Name)
			a.Users = append(a.Users, worldUser{
				worldClaimInfo: claimInfo(un, &uc.ClaimsData),
				IssuerAccount:  uc.IssuerAccount,
				JWT:            strings.TrimSpace(string(d)),
				Keys:           userKeyRefs(uc),
			})
		}
		o.Accounts = append(o.Accounts, a)
	}
	// a jwt anywhere else isn't part of the store and wouldn't be backed up,
	// as one an old nsc wrote under a name with a path in it
	err = filepath.WalkDir(s.Dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".jwt") && !expected[p] {
			c.layout = append(c.layout, badKeyFile{p, "isn't where nsc keeps jwts"})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return o, nil
}
