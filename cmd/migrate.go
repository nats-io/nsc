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
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	cli "github.com/nats-io/cliprompts/v2"
	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/spf13/cobra"

	"github.com/nats-io/nsc/v2/cmd/store"
)

func createMigrateCmd() *cobra.Command {
	var params MigrateCmdParams
	var cmd = &cobra.Command{
		Hidden: true,

		Short:   "Migrate an account to the current operator",
		Example: "migrate --url <path or url to account jwt>",
		Use:     `migrate`,
		Args:    MaxArgs(0),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := RunAction(cmd, args, &params); err != nil {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&params.url, "url", "u", "", "path or url to import jwt from")
	cmd.Flags().StringVarP(&params.storeDir, "operator-dir", "", "", "path to an operator dir - all accounts are migrated")
	cmd.Flags().BoolVarP(&params.overwrite, "force", "F", false, "overwrite accounts with the same name")
	cmd.Flags().StringVar(&params.issuerKey, "issuer-key", "", "full public key or seed of the foreign post-quantum operator to verify the migrated account JWT")
	return cmd
}

func init() {
	GetRootCmd().AddCommand(createMigrateCmd())
}

type MigrateCmdParams struct {
	url       string
	storeDir  string
	overwrite bool
	issuerKey string
	Jobs      []*MigrateJob
}

func (p *MigrateCmdParams) SetDefaults(ctx ActionCtx) error {
	if p.url != "" && p.storeDir != "" {
		return fmt.Errorf("specify one of --url or --store-dir")
	}
	return nil
}

func (p *MigrateCmdParams) PreInteractive(ctx ActionCtx) error {
	ok, err := cli.Confirm("migrate all accounts under a particular operator", true)
	if err != nil {
		return err
	}
	if ok {
		p.storeDir, err = cli.Prompt("specify the directory for the operator", "", cli.Val(func(v string) error {
			_, err := store.LoadStore(v)
			return err
		}))
		if err != nil {
			return err
		}
	} else {
		p.url, err = cli.Prompt("account jwt url/or path ", p.url, cli.Val(func(v string) error {
			// we expect either a file or url
			if IsURL(v) {
				return nil
			}
			v, err := Expand(v)
			if err != nil {
				return err
			}
			_, err = os.Stat(v)
			return err
		}))
		if err != nil {
			return err
		}
	}
	return nil
}

func (p *MigrateCmdParams) Load(ctx ActionCtx) error {
	var err error
	if p.storeDir != "" {
		p.storeDir, err = Expand(p.storeDir)
		if err != nil {
			return err
		}

		s, err := store.LoadStore(p.storeDir)
		if err != nil {
			return fmt.Errorf("error loading operator %#q: %v", p.storeDir, err)
		}
		names, err := s.ListSubContainers(store.Accounts)
		if err != nil {
			return fmt.Errorf("error listing accounts in %#q: %v", p.storeDir, err)
		}
		for _, n := range names {
			mj := NewMigrateJob(filepath.Join(p.storeDir, store.Accounts, n, store.JwtName(n)), p.overwrite)
			mj.sourceStore = s
			mj.issuerKey = p.issuerKey
			p.Jobs = append(p.Jobs, &mj)
		}
	} else {
		mj := NewMigrateJob(p.url, p.overwrite)
		mj.issuerKey = p.issuerKey
		p.Jobs = append(p.Jobs, &mj)
	}

	for _, j := range p.Jobs {
		j.Load(ctx)
	}
	return nil
}

func (p *MigrateCmdParams) PostInteractive(ctx ActionCtx) error {
	for _, j := range p.Jobs {
		if j.OK() {
			j.PostInteractive(ctx)
		}
	}
	return nil
}

func (p *MigrateCmdParams) Validate(ctx ActionCtx) error {
	for _, j := range p.Jobs {
		if j.OK() {
			j.Validate(ctx)
		}
	}
	return nil
}

func (p *MigrateCmdParams) Run(ctx ActionCtx) (store.Status, error) {
	var jobs store.MultiJob
	sources := map[string]string{}
	for _, j := range p.Jobs {
		j.sources = sources
	}
	for _, j := range p.Jobs {
		if j.OK() {
			j.Run(ctx)
		}
	}
	// a user whose account wasn't in the store yet may be of an account that a
	// later job migrated
	for _, j := range p.Jobs {
		pending := j.pending
		j.pending = nil
		for _, up := range pending {
			j.migrateUserFile(ctx, up, true)
		}
	}
	for _, j := range p.Jobs {
		j.finish()
		jobs = append(jobs, j.status)
	}
	m, err := jobs.Summary()
	if m != "" {
		ctx.CurrentCmd().Println(m)
	}
	return jobs, err
}

type MigrateJob struct {
	accountToken  string
	claim         *jwt.AccountClaims
	url           string
	isFileImport  bool
	operator      string
	migratedUsers []*jwt.UserClaims
	userStatus    []store.Status
	pending       []string
	// sources maps account/user name to the file it was migrated from, shared
	// by the jobs of a run
	sources     map[string]string
	remote      *store.Report
	ran         bool
	overwrite   bool
	issuerKey   string
	sourceStore *store.Store

	status store.Status
}

func NewMigrateJob(url string, overwrite bool) MigrateJob {
	return MigrateJob{url: url, overwrite: overwrite, status: &store.Report{}}
}

func (j *MigrateJob) OK() bool {
	code := j.status.Code()
	return code == store.OK || code == store.NONE
}

func accountKeys(ac *jwt.AccountClaims) []string {
	var keys []string
	if pid := ac.PrincipalID(); pid != "" {
		keys = append(keys, pid)
	}
	if ac.Subject != "" && (len(keys) == 0 || keys[0] != ac.Subject) {
		keys = append(keys, ac.Subject)
	}
	keys = append(keys, ac.SigningKeys.Keys()...)
	return keys
}

func decodeAccountForMigrate(ctx ActionCtx, token string, sourceStore *store.Store, issuerKey string) (*jwt.AccountClaims, error) {
	if issuerKey != "" {
		kp, kerr := store.ResolveKey(issuerKey)
		if kerr != nil || kp == nil {
			return nil, fmt.Errorf("failed to resolve --issuer-key: %v", kerr)
		}
		pub, perr := kp.PublicKey()
		if perr != nil {
			return nil, fmt.Errorf("failed to extract public key from --issuer-key: %v", perr)
		}
		decoded, derr := jwt.DecodeWithKey(strings.TrimSpace(token), pub)
		if derr != nil {
			return nil, derr
		}
		mac, ok := decoded.(*jwt.AccountClaims)
		if !ok {
			return nil, errors.New("not account claim")
		}
		return mac, nil
	}
	if sourceStore != nil {
		if mac, merr := sourceStore.DecodeAccountClaims(token); merr == nil {
			return mac, nil
		}
	}
	ac, err := ctx.StoreCtx().Store.DecodeAccountClaims(token)
	if err == nil {
		return ac, nil
	}
	if !errors.Is(err, jwt.ErrIssuerKeyRequired) {
		return nil, err
	}
	// Check other local operators in case migrating between local operator stores.
	cfg := GetConfig()
	for _, opName := range cfg.ListOperators() {
		if s, serr := cfg.LoadStore(opName); serr == nil {
			if mac, merr := s.DecodeAccountClaims(token); merr == nil {
				return mac, nil
			}
		}
	}
	return nil, fmt.Errorf("%w (supply --issuer-key with the source operator's full public key to verify before migrating)", err)
}

func (j *MigrateJob) Load(ctx ActionCtx) {
	if j.url == "" {
		j.status = store.ErrorStatus("an url or path to the account jwt is required")
		return
	}
	data, err := LoadFromFileOrURL(j.url)
	if err != nil {
		j.status = store.ErrorStatus("error loading from %#q: %v", j.url, err)
		return
	}
	j.isFileImport = !IsURL(j.url)

	j.accountToken, err = jwt.ParseDecoratedJWT(data)
	if err != nil {
		j.status = store.ErrorStatus("error parsing JWT: %v", err)
		return
	}
	j.claim, err = decodeAccountForMigrate(ctx, j.accountToken, j.sourceStore, j.issuerKey)
	if err != nil {
		j.status = store.ErrorStatus("error decoding JWT: %v", err)
		return
	}
}

func (j *MigrateJob) PostInteractive(ctx ActionCtx) {
	if ctx.StoreCtx().Store.HasAccount(j.claim.Name) && !j.overwrite {
		aac, err := ctx.StoreCtx().Store.ReadAccountClaim(j.claim.Name)
		if err != nil {

			j.status = store.ErrorStatus("error reading account JWT: %v", err)
			return
		}
		j.overwrite = aac.Subject == j.claim.Subject
		if !j.overwrite {
			j.overwrite, err = cli.Confirm("account %q already exists under the current operator, replace it", false)
			if err != nil {
				j.status = store.ErrorStatus("%v", err)
				return
			}
		}
	}
}

func (j *MigrateJob) Validate(ctx ActionCtx) {
	if j.isFileImport {
		parent := ctx.StoreCtx().Store.Dir
		// it is already determined to be a file
		fp, err := Expand(j.url)
		if err != nil {
			j.status = store.ErrorStatus("%v", err)
			return
		}
		if strings.HasPrefix(fp, parent) {
			j.status = store.ErrorStatus("cannot migrate %q onto itself", fp)
			return
		}
	}

	if !j.overwrite && ctx.StoreCtx().Store.HasAccount(j.claim.Name) {
		j.status = store.ErrorStatus("account %q already exists, specify --force to overwrite", j.claim.Name)
		return
	}

	keys := accountKeys(j.claim)
	var hasOne bool
	for _, k := range keys {
		kp, _ := ctx.StoreCtx().KeyStore.GetKeyPair(k)
		if kp != nil {
			hasOne = true
			break
		}
	}
	if !hasOne {
		j.status = store.ErrorStatus("unable to find an account key for %q - need one of %s", j.claim.Name, strings.Join(keys, ", "))
		return
	}
}

func (j *MigrateJob) Run(ctx ActionCtx) {
	ctx.CurrentCmd().SilenceUsage = true
	j.operator = ctx.StoreCtx().Operator.Name

	token, err := jwt.ParseDecoratedJWT([]byte(j.accountToken))
	if err != nil {
		j.status = store.ErrorStatus("%v", err)
		return
	}
	ac, err := decodeAccountForMigrate(ctx, token, j.sourceStore, j.issuerKey)
	if err != nil {
		j.status = store.ErrorStatus("%v", err)
		return
	}

	if ctx.StoreCtx().Store.IsManaged() {
		keys := accountKeys(ac)

		// need to sign it with any key we can get
		var kp nkeys.KeyPair
		for _, k := range keys {
			kp, _ = ctx.StoreCtx().KeyStore.GetKeyPair(k)
			if kp != nil {
				break
			}
		}
		if kp == nil {
			j.status = store.ErrorStatus("unable to find any account keys - need any of %s", strings.Join(keys, ", "))
			return
		}
		j.accountToken, err = ac.Encode(kp)
		if err != nil {
			j.status = store.ErrorStatus("%v", err)
			return
		}
	} else if op, oerr := ctx.StoreCtx().Store.ReadOperatorClaim(); oerr == nil && op != nil && !op.DidSign(ac) {
		var opSigners []string
		for _, k := range op.SigningKeys {
			opSigners = append(opSigners, store.CanonicalKeyID(k))
		}
		if !op.StrictSigningKeyUsage {
			opSigners = append(opSigners, op.Subject)
		}
		if opKP := storedSigner(ctx.StoreCtx().KeyStore, opSigners, false); opKP != nil {
			defer opKP.Wipe()
			j.accountToken, err = ac.Encode(opKP)
			if err != nil {
				j.status = store.ErrorStatus("%v", err)
				return
			}
		}
	}

	remote, err := ctx.StoreCtx().Store.StoreClaim([]byte(j.accountToken))
	if err != nil {
		j.status = store.ErrorStatus("failed to migrate %q: %v", ac.Name, err)
		return
	}

	j.remote = remote
	j.ran = true

	// a user file that can't be migrated is reported by its path, and the
	// other users are still migrated
	if j.isFileImport {
		udir := filepath.Join(filepath.Dir(j.url), store.Users)
		fi, err := os.Stat(udir)
		if err == nil && fi.IsDir() {
			dirEntries, err := os.ReadDir(udir)
			if err != nil {
				j.status = store.ErrorStatus("%v", err)
				j.ran = false
				return
			}
			for _, v := range dirEntries {
				n := v.Name()
				if !v.IsDir() && filepath.Ext(n) == ".jwt" {
					j.migrateUserFile(ctx, filepath.Join(udir, n), false)
				}
			}
		}
	}
}

// migrateUserFile migrates the user in file up to the account that issued it.
// A user whose account isn't in the store is kept for a retry once all the
// accounts are migrated, unless final.
func (j *MigrateJob) migrateUserFile(ctx ActionCtx, up string, final bool) {
	if j.sources == nil {
		j.sources = map[string]string{}
	}
	uc, account, err := migrateUser(ctx, up, j.sources)
	switch {
	case errors.Is(err, errAccountNotInStore) && !final:
		j.pending = append(j.pending, up)
	case errors.Is(err, errDuplicateUser):
		j.userStatus = append(j.userStatus, store.WarningStatus("user %#q: %v", up, err))
	case err != nil:
		j.userStatus = append(j.userStatus, store.ErrorStatus("user %#q: %v", up, err))
	default:
		j.migratedUsers = append(j.migratedUsers, uc)
		if account != j.claim.Name {
			j.userStatus = append(j.userStatus, store.WarningStatus("user %#q: filed under account %q, it was in the directory of account %q", up, account, j.claim.Name))
		}
	}
}

// finish sets the status of a job that ran.
func (j *MigrateJob) finish() {
	if !j.ran {
		return
	}
	m := fmt.Sprintf("migrated %q to operator %q", j.claim.Name, j.operator)
	um := ""
	if j.isFileImport {
		um = fmt.Sprintf("%d users migrated", len(j.migratedUsers))
		if len(j.migratedUsers) == 0 {
			um = "no users migrated"
		}
		failed := 0
		for _, s := range j.userStatus {
			if s.Code() == store.ERR {
				failed++
			}
		}
		if failed > 0 {
			um = fmt.Sprintf("%s, %d users not migrated", um, failed)
		}
	}
	r := store.NewReport(store.OK, "%s [%s]", m, um)
	if j.remote != nil {
		r.Details = append(r.Details, j.remote)
	}
	r.Add(j.userStatus...)
	j.status = r
}

var errAccountNotInStore = errors.New("is not in the store")

// errDuplicateUser is a user whose name was already migrated to its account
var errDuplicateUser = errors.New("duplicate user")

// migrateUser stores the user JWT in file up under the account that issued it,
// and returns the name of that account.
func migrateUser(ctx ActionCtx, up string, sources map[string]string) (*jwt.UserClaims, string, error) {
	d, err := Read(up)
	if err != nil {
		return nil, "", err
	}
	s, err := jwt.ParseDecoratedJWT(d)
	if err != nil {
		return nil, "", err
	}
	ut, err := jwt.ParseUnverified(s)
	if err != nil {
		return nil, "", err
	}
	st := ctx.StoreCtx().Store
	id := store.IssuingAccountID(ut)
	account, _, ok := st.AccountByID(id)
	if !ok {
		return nil, "", fmt.Errorf("account with public key %q %w", id, errAccountNotInStore)
	}
	uc, err := st.DecodeUserClaims(s, account)
	if err != nil {
		return nil, "", err
	}
	// two files for the same user name, maybe from different directories:
	// neither replaces the other, the user decides which to keep
	key := account + "/" + uc.Name
	if from, ok := sources[key]; ok {
		return nil, "", fmt.Errorf("%w %q in account %q ignored, kept %#q", errDuplicateUser, uc.Name, account, from)
	}
	if err := st.StoreRaw([]byte(s)); err != nil {
		return nil, "", err
	}
	sources[key] = up
	return uc, account, nil
}
