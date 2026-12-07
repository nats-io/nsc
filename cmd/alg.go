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
	"fmt"
	"strings"

	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/internal/fips"
)

const (
	signingAlgUsage = "key algorithm (ed25519, mldsa44, mldsa65, mldsa87)"
	curveAlgUsage   = "curve key algorithm (x25519, xwing)"
	anyAlgUsage     = "key algorithm (ed25519, mldsa44, mldsa65, mldsa87, x25519, xwing)"
)

func parseKeyAlg(s string) (nkeys.Alg, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "ed25519":
		return nkeys.AlgEd25519, nil
	case "mldsa44", "ml-dsa-44":
		return nkeys.AlgMLDSA44, nil
	case "mldsa65", "ml-dsa-65":
		return nkeys.AlgMLDSA65, nil
	case "mldsa87", "ml-dsa-87":
		return nkeys.AlgMLDSA87, nil
	case "x25519":
		return nkeys.AlgX25519, nil
	case "xwing", "x-wing", "xwing-ml-dsa-44":
		return nkeys.AlgXWingMLDSA44, nil
	default:
		return nkeys.AlgUnknown, fmt.Errorf("unsupported algorithm %q (supported: ed25519, mldsa44, mldsa65, mldsa87, x25519, xwing)", s)
	}
}

func parseSigningAlg(s string, defaultAlg nkeys.Alg) (nkeys.Alg, error) {
	if strings.TrimSpace(s) == "" {
		if defaultAlg == nkeys.AlgUnknown {
			return nkeys.AlgMLDSA44, nil
		}
		return defaultAlg, nil
	}
	alg, err := parseKeyAlg(s)
	if err != nil {
		return nkeys.AlgUnknown, err
	}
	switch alg {
	case nkeys.AlgEd25519, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87:
		return alg, nil
	default:
		return nkeys.AlgUnknown, fmt.Errorf("algorithm %q is not a signing algorithm (supported: ed25519, mldsa44, mldsa65, mldsa87)", s)
	}
}

func parseCurveAlg(s string, defaultAlg nkeys.Alg) (nkeys.Alg, error) {
	if strings.TrimSpace(s) == "" {
		if defaultAlg == nkeys.AlgUnknown {
			return nkeys.AlgXWingMLDSA44, nil
		}
		return defaultAlg, nil
	}
	alg, err := parseKeyAlg(s)
	if err != nil {
		return nkeys.AlgUnknown, err
	}
	switch alg {
	case nkeys.AlgX25519, nkeys.AlgXWingMLDSA44:
		return alg, nil
	default:
		return nkeys.AlgUnknown, fmt.Errorf("algorithm %q is not a curve algorithm (supported: x25519, xwing)", s)
	}
}

func parseAlgForPrefix(prefix nkeys.PrefixByte, s string, defaultAlg nkeys.Alg) (nkeys.Alg, error) {
	if prefix == nkeys.PrefixByteCurve {
		return parseCurveAlg(s, defaultAlg)
	}
	return parseSigningAlg(s, defaultAlg)
}

func curveAlgForSigningAlg(signingAlg nkeys.Alg) nkeys.Alg {
	if signingAlg == nkeys.AlgEd25519 {
		return nkeys.AlgX25519
	}
	return nkeys.AlgXWingMLDSA44
}

func signingAlgFromKey(key string) nkeys.Alg {
	alg := nkeys.Algorithm(key)
	switch alg {
	case nkeys.AlgEd25519, nkeys.AlgMLDSA44, nkeys.AlgMLDSA65, nkeys.AlgMLDSA87:
		return alg
	default:
		return nkeys.AlgMLDSA44
	}
}

func createPairWithAlg(prefix nkeys.PrefixByte, alg nkeys.Alg, fipsOp string) (nkeys.KeyPair, error) {
	if prefix == nkeys.PrefixByteCurve && fips.Enforced() {
		algoName := "X25519"
		if alg == nkeys.AlgXWingMLDSA44 {
			algoName = "X-Wing (includes X25519)"
		}
		return nil, fips.DisabledError(fipsOp, algoName)
	}
	return nkeys.CreatePairWithAlg(prefix, alg)
}
