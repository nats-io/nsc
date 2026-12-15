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

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
	"github.com/nats-io/nsc/v2/cmd/store"
)

// resignFlagUsage is the help of --resign on the edit commands
const resignFlagUsage = "re-sign the JWT; with -K, re-sign with that key (other edit flags still apply)"

// resignHint is appended to errors of a re-sign without -K
const resignHint = "pass -K <key> to re-sign with a current key of the parent"

// keyFlagGiven reports whether -K was given on the command line. KeyPathFlag
// alone can't tell, as resolving a signer may set it.
func keyFlagGiven(ctx ActionCtx) bool {
	return ctx.CurrentCmd().Flags().Changed("private-key")
}

// managedResignError is the error of a re-sign without -K of an account in a
// managed store: the operator service signs the account JWT, so its issuer's
// seed is never local.
func managedResignError(account string) error {
	return fmt.Errorf("unable to re-sign account %q: in a managed store the account JWT is signed by the operator service - "+
		"pass -K <account key> to sign it with the account key for the service to re-sign, as edits in a managed store do", account)
}

// issuerKeyForResign loads the seed of issuer, the key that signed the JWT of
// what, for a re-sign or reissue (action) without -K. It never falls back to
// another key. hint is appended to the error.
func issuerKeyForResign(ctx ActionCtx, action, what, issuer, hint string) (nkeys.KeyPair, error) {
	kp, err := ctx.StoreCtx().KeyStore.GetKeyPair(issuer)
	if err != nil || kp == nil {
		return nil, fmt.Errorf("unable to %s %s: the private key of its issuer %q is not in the keystore - %s",
			action, what, store.CanonicalKeyID(issuer), hint)
	}
	return kp, nil
}

// setUserIssuerAccount sets the issuer account of uc for the signer signerID:
// the account when a signing key signs, none when the account key does.
func setUserIssuerAccount(uc *jwt.UserClaims, ac *jwt.AccountClaims, signerID string) {
	if signerID != ac.Subject {
		uc.IssuerAccount = ac.Subject
	} else {
		uc.IssuerAccount = ""
	}
}

// checkOperatorSignerForAccount verifies that kp is a current key of the
// operator that can sign accounts: a signing key, or the identity key unless
// the operator requires signing keys.
func checkOperatorSignerForAccount(oc *jwt.OperatorClaims, kp nkeys.KeyPair) error {
	id, err := kp.ID()
	if err != nil {
		return err
	}
	if id == oc.Subject {
		if oc.StrictSigningKeyUsage {
			return fmt.Errorf("operator %q requires accounts to be signed with a signing key", oc.Name)
		}
		return nil
	}
	if oc.HasSigningKey(id) {
		return nil
	}
	return fmt.Errorf("key %q is not a current key of operator %q", id, oc.Name)
}
