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
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// tests run against a nats-server binary rather than an embedded server, so
// nsc's dependencies don't have to match the server's

// testPorts are the urls a running nats-server listens on, as it reports
// them in its ports file
type testPorts struct {
	Nats       []string `json:"nats,omitempty"`
	Monitoring []string `json:"monitoring,omitempty"`
	WebSocket  []string `json:"websocket,omitempty"`
}

// testServer is a nats-server process started by a test
type testServer struct {
	cmd  *exec.Cmd
	done chan error
	log  string
}

// natsServerBin returns the nats-server to test against: NATS_SERVER_BIN, or
// nats-server on the PATH
func natsServerBin(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("NATS_SERVER_BIN"); p != "" {
		return p
	}
	p, err := exec.LookPath("nats-server")
	if err != nil {
		t.Fatal("this test needs a nats-server binary on the PATH, or its path in NATS_SERVER_BIN")
	}
	return p
}

// serverEnv is the environment for the server: the test's, without the FIPS
// settings meant for nsc
func serverEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GODEBUG=") || strings.HasPrefix(kv, "GOFIPS140=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// checkServerConfig runs nats-server -t on config, which parses it the way
// the server would and exits
func checkServerConfig(t *testing.T, config string) {
	t.Helper()
	cmd := exec.Command(natsServerBin(t), "-t", "-c", config)
	cmd.Env = serverEnv()
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "nats-server -t -c %s: %s", config, out)
}

// startNatsServer runs nats-server with config on random client and
// monitoring ports, and returns once it accepts connections; its ports file
// and log go in dir
func startNatsServer(t *testing.T, config string, dir string) (*testServer, *testPorts) {
	t.Helper()
	require.NoError(t, os.MkdirAll(dir, 0o700))
	s := &testServer{done: make(chan error, 1), log: filepath.Join(dir, "nats-server.log")}
	s.cmd = exec.Command(natsServerBin(t), "-c", config,
		"-p", "-1", "-m", "-1",
		"--ports_file_dir", dir,
		"-l", s.log)
	s.cmd.Env = serverEnv()
	require.NoError(t, s.cmd.Start())
	go func() { s.done <- s.cmd.Wait() }()

	ports, err := s.waitForPorts(dir, 10*time.Second)
	if err != nil {
		s.stop()
		t.Fatalf("nats-server -c %s: %v\n%s", config, err, s.logContents())
	}
	return s, ports
}

// waitForPorts reads the ports file the server writes once it is listening,
// then waits until its client port accepts connections
func (s *testServer) waitForPorts(dir string, max time.Duration) (*testPorts, error) {
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		select {
		case err := <-s.done:
			s.done <- err
			return nil, fmt.Errorf("exited: %v", err)
		default:
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.ports"))
		if len(files) == 1 {
			var p testPorts
			if d, err := os.ReadFile(files[0]); err == nil && json.Unmarshal(d, &p) == nil && len(p.Nats) > 0 {
				if u, err := url.Parse(p.Nats[0]); err == nil {
					if c, err := net.DialTimeout("tcp", u.Host, time.Second); err == nil {
						c.Close()
						return &p, nil
					}
				}
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	return nil, fmt.Errorf("not ready after %v", max)
}

// reloadError sends the server a reload (SIGHUP) and returns the reason it
// logged for refusing it, or "" if it didn't; not on windows, which has no
// SIGHUP
func (s *testServer) reloadError(t *testing.T) string {
	t.Helper()
	require.NoError(t, s.cmd.Process.Signal(syscall.SIGHUP))
	const failed = "Failed to reload server configuration: "
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		l := s.logContents()
		if i := strings.Index(l, failed); i >= 0 {
			reason, _, _ := strings.Cut(l[i+len(failed):], "\n")
			return reason
		}
		time.Sleep(25 * time.Millisecond)
	}
	return ""
}

func (s *testServer) logContents() string {
	d, _ := os.ReadFile(s.log)
	return string(d)
}

// stop kills the server and waits for it to exit
func (s *testServer) stop() {
	if s == nil || s.cmd.Process == nil {
		return
	}
	_ = s.cmd.Process.Kill()
	select {
	case <-s.done:
	case <-time.After(10 * time.Second):
	}
}

// getJSON reads a monitoring endpoint of the running server into v
func (ts *TestStore) getJSON(t *testing.T, path string, v any) {
	t.Helper()
	if ts.ports == nil || len(ts.ports.Monitoring) == 0 {
		t.Fatal("no server running")
	}
	r, err := http.Get(ts.ports.Monitoring[0] + path)
	require.NoError(t, err)
	defer r.Body.Close()
	body, err := io.ReadAll(r.Body)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(body, v))
}
