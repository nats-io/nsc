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

package home

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestHomeDirs(t *testing.T) {
	origHome := home
	origConfig := config
	origData := data
	t.Cleanup(func() {
		home = origHome
		config = origConfig
		data = origData
	})

	tmp := t.TempDir()
	home = tmp
	prev := SetTestConfigDir(filepath.Join(tmp, "xdg_cfg"))
	require.Equal(t, origConfig, prev)
	data = filepath.Join(tmp, "xdg_data")

	// envOrValue fallback and env hit.
	t.Setenv("NSC_TEST_HOME_ENV", "")
	require.Equal(t, "fallback", envOrValue("NSC_TEST_HOME_ENV", "fallback"))
	t.Setenv("NSC_TEST_HOME_ENV", "from-env")
	require.Equal(t, "from-env", envOrValue("NSC_TEST_HOME_ENV", "fallback"))

	// Default XDG paths when neither old nor new exist.
	require.Equal(t, filepath.Join(config, "nats", "nsc"), NscConfigHome())
	require.Equal(t, filepath.Join(data, "nats", "nsc", StoresSubDirName), NscDataHome(StoresSubDirName))
	require.Equal(t, filepath.Join(data, "nats", "nsc", KeysSubDirName), NscDataHome(KeysSubDirName))
	require.Equal(t, filepath.Join(config, "nats", "context"), NatsCliContextDir())

	// Legacy config/data paths are returned when only old paths exist.
	require.NoError(t, os.MkdirAll(oldConfigDir(), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(oldConfigDir(), "nsc.json"), []byte("{}"), 0o600))
	require.Equal(t, oldConfigDir(), NscConfigHome())

	require.NoError(t, os.MkdirAll(oldDataDir(KeysSubDirName), 0o700))
	require.NoError(t, os.MkdirAll(oldDataDir(StoresSubDirName), 0o700))
	require.Equal(t, oldDataDir(KeysSubDirName), NscDataHome(KeysSubDirName))
	require.Equal(t, oldDataDir(StoresSubDirName), NscDataHome(StoresSubDirName))

	// New XDG paths take precedence once created.
	require.NoError(t, os.MkdirAll(configHome(), 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(configHome(), "nsc.json"), []byte("{}"), 0o600))
	require.Equal(t, configHome(), NscConfigHome())

	require.NoError(t, os.MkdirAll(dataHome(KeysSubDirName), 0o700))
	require.Equal(t, dataHome(KeysSubDirName), NscDataHome(KeysSubDirName))
}
