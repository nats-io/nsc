// Copyright 2025-2025 The NATS Authors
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
	"github.com/stretchr/testify/require"
	"path/filepath"
	"strings"
	"testing"
)

func Test_RttTool(t *testing.T) {
	ts := NewTestStore(t, "O")
	defer ts.Done(t)

	ts.AddAccount(t, "SYS")

	oc, err := ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	oc.SystemAccount = ts.GetAccountPublicKey(t, "SYS")
	token, err := oc.Encode(ts.OperatorKey)
	require.NoError(t, err)
	require.NoError(t, ts.Store.StoreRaw([]byte(token)))

	ts.AddAccount(t, "A")
	ts.AddUser(t, "A", "a")

	serverconf := filepath.Join(ts.Dir, "server.conf")
	_, err = ExecuteCmd(createServerConfigCmd(), []string{"--mem-resolver", "--config-file", serverconf}...)
	require.NoError(t, err)
	ports := ts.RunServerWithConfig(t, serverconf)

	// the server runs on a random port, so the operator's service url is set
	// once it is known
	serviceURL := ports.Nats[0]
	for _, u := range ports.Nats {
		if strings.Contains(u, "127.0.0.1") {
			serviceURL = u
		}
	}
	oc, err = ts.Store.ReadOperatorClaim()
	require.NoError(t, err)
	oc.OperatorServiceURLs.Add(serviceURL)
	token, err = oc.Encode(ts.OperatorKey)
	require.NoError(t, err)
	require.NoError(t, ts.Store.StoreRaw([]byte(token)))

	out, err := ExecuteCmd(createToolRTTCmd(), "--account", "A", "--user", "a")
	require.NoError(t, err)
	require.Contains(t, out.Out, "round trip time to ["+serviceURL+"]")
}
