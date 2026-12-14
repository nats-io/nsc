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

package fips

import (
	"strings"
	"testing"
)

func TestDisabledErrorMessage(t *testing.T) {
	err := DisabledError("nsc generate nkey --curve", "X25519")
	if err == nil {
		t.Fatal("expected non-nil error")
	}
	msg := err.Error()
	for _, want := range []string{"FIPS", "X25519", "nsc generate nkey --curve", "non-FIPS build"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error message %q missing %q", msg, want)
		}
	}
}

func TestCheckWebSocketURLAndMode(t *testing.T) {
	_ = Enabled()
	if err := CheckWebSocketURL("nats://127.0.0.1:4222", "https://example.com"); err != nil {
		t.Fatalf("unexpected error for non-ws URLs: %v", err)
	}
	err := CheckWebSocketURL("nats://127.0.0.1:4222,wss://example.com")
	if Enforced() && err == nil {
		t.Fatal("expected error for wss:// under enforced FIPS")
	}
	if !Enforced() && err != nil {
		t.Fatalf("unexpected error for wss:// outside enforced FIPS: %v", err)
	}
}
