// Copyright 2018-2025 The NATS Authors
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
	"github.com/nats-io/nsc/v2/cmd/store"

	cli "github.com/nats-io/cliprompts/v2"
	"github.com/nats-io/jwt/v2"
	"github.com/spf13/cobra"
)

func createDescribeJwtCmd() *cobra.Command {
	var params DescribeFile
	var cmd = &cobra.Command{
		Use:          "jwt",
		Short:        "Describe a jwt/creds file",
		Args:         MaxArgs(0),
		Example:      fmt.Sprintf("%s describe jwt -f pathorurl\n%s describe jwt -f A-change.jwt --fingerprint", GetToolName(), GetToolName()),
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := RunStoreLessAction(cmd, args, &params); err != nil {
				return err
			}
			return nil
		},
	}
	cmd.Flags().StringVarP(&params.outputFile, "output-file", "o", "--", "output file, '--' is stdout")
	cmd.Flags().StringVarP(&params.file, "file", "f", "", "a token file or url to a token file")
	cmd.Flags().BoolVar(&params.fingerprint, "fingerprint", false, "print only the fingerprint of the token: the hex sha-256 of the token, white space trimmed")

	return cmd
}

func init() {
	describeCmd.AddCommand(createDescribeJwtCmd())
}

type DescribeFile struct {
	file        string
	fingerprint bool
	BaseDescribe
}

func (p *DescribeFile) SetDefaults(ctx ActionCtx) error {
	return nil
}

func (p *DescribeFile) PreInteractive(ctx ActionCtx) error {
	var err error
	p.file, err = cli.Prompt("token file or url", p.file)
	return err
}

func (p *DescribeFile) Load(ctx ActionCtx) error {
	var err error
	if p.file == "" {
		ctx.CurrentCmd().SilenceErrors = false
		ctx.CurrentCmd().SilenceUsage = false
		return errors.New("file is required")
	}
	p.raw, err = LoadFromFileOrURL(p.file)
	if err != nil {
		return err
	}
	if p.fingerprint {
		// any jwt, including ones nsc can't describe
		token, err := jwt.ParseDecoratedJWT(p.raw)
		if err != nil {
			return err
		}
		p.raw = []byte(token)
		return nil
	}
	return p.InitWithStore(ctx.StoreCtx().Store)
}

func (p *DescribeFile) Validate(_ ActionCtx) error {
	return nil
}

func (p *DescribeFile) PostInteractive(_ ActionCtx) error {
	return nil
}

func (p *DescribeFile) Run(ctx ActionCtx) (store.Status, error) {
	if p.fingerprint {
		_, err := fmt.Fprintln(ctx.CurrentCmd().OutOrStdout(), jwtFingerprint(string(p.raw)))
		return nil, err
	}
	return p.Describe(ctx)
}
