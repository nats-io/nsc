# Changing an Account's Identity Key With a Third-Party Operator

Changing an account's identity key hands the account to whoever holds the new
key. Before the operator reissues the account with a new identity, it must be
sure the change is not someone trying to take the account over. An ID change
request carries that proof. It is signed by the account's current identity key,
which asks for the change, and by each new key, which agrees to it by signing.
The trusted channel the request arrives through identifies who sent it.

This outlines a process within nsc for performing such an ID change when the
operator is a third party: the account owner's store doesn't hold the operator
key. The owner creates the request with nsc, and the operator checks it and
reissues the account with nsc. When one store holds both the operator and the
account, `nsc reissue account` rotates the identity directly; that is a single
trust domain and outside this process.

> **Note:** this process is one way to establish trust in an ID change, and an
> example of what such a process should consider. An operator may have other
> means to authenticate a request. The nsc commands illustrate how to keep trust
> intact while the account's own trust anchor changes.

> **Note:** the operator must be post-quantum (`nsc reissue operator`):
> `create` and `process` both refuse to run otherwise.

## Scope

The request is for a **planned** rotation: moving an account to post-quantum
keys, or to new post-quantum keys, before anything is broken. If the current
identity key is lost, or may be compromised, do not use this flow. That is an
incident, handled with the operator by other means; nsc does not offer a way to
change an account's identity without proof from its current key.

> **Note:** this is why an account's identity key should be kept offline, locked
> away, and used for nothing but changing the account, while users and other
> entities are signed with signing keys. Strict signing key usage
> (`--require-signing-keys`) enforces this. A signing key that is lost or exposed
> can be removed and replaced in an ordinary account change; the identity key can
> only be replaced with proof from itself.

## How it works

The change starts with the account owner. The owner uses nsc's `csr` commands to
create two post-quantum keys, a new identity key and a new signing key, and to
generate the request. The owner's store must have the operator's current JWT,
since the request is addressed to the operator's ID. Nothing in the owner's store
changes except that the new keys are added to the keystore: the account stays as
it is until the operator has reissued it.

An owner who doesn't keep these keys in the keystore can supply them instead:
`-K` gives the current identity key, and `--new-key` and `--new-signing-key` give
the new keys, each as a seed or a path to one. Keys given this way are used, never
stored; import them (`nsc import keys --dir`) before signing with them after the
change.

The request is two nested JWTs:

- the **request**, signed by the new identity key, names the account, the new
  identity's public key and the new signing key. The new signing key proves it
  is held, and agrees to serve the new identity, by signing the request's issuer
  (the new identity's ID);
- the **envelope**, signed by the current identity key, holds the request, and
  says the owner of the account asks this operator for this change.

The request carries no account configuration: it asks for a new identity and a
new signing key, nothing else. Both JWTs share one validity window (`nbf` to
`exp`), set when the request is created.

When nsc writes the request it prints its fingerprint, the hex SHA-256 of the
token. The owner sends the request to the operator over a channel the operator
trusts (email from a known contact, a portal login, in person) and gives the
operator the fingerprint through that channel.

The operator processes the request with nsc. nsc prints the fingerprint of the
token it received and the change it asks for (from the current identity to the
new one); the operator compares the fingerprint with the one the owner gave, or
passes it with `--fingerprint` for nsc to compare. nsc then checks the request
(see [What the operator checks](#what-the-operator-checks)). If everything
holds, the operator reissues **its own** copy of the account: the new identity
key becomes the account's identity, the new signing key is added, and the old
identity key stays on as a signing key unless the account uses strict signing
key usage (see [Keeping existing users running](#keeping-existing-users-running)).
Nothing else in the account changes. The operator signs the result, installs it
in its store and deploys it. From that moment the change is live.

Finally the owner brings their own store up to date: with `nsc pull` if they
have access to the operator's account server or resolver, which returns the
account as the operator has it, or otherwise by importing the account JWT the
operator sends back. From then on the new key is the
account's identity. The old key keeps working as a signing key, so nothing that
is running breaks, and the owner moves users and import tokens to the new
signing key at their own pace.

## The flow at a glance

| Step | Who | What | Command |
| --- | --- | --- | --- |
| 0 | owner | back up, and check the account and operator are current and valid | `nsc backup`, `nsc validate -a A` |
| 1 | owner | create the new keys and the request; note the fingerprint | `nsc csr create-id-change-request -a A -o A-change.jwt [--expires 1h]` |
| 2 | owner | send `A-change.jwt` and the fingerprint to the operator over a trusted channel | |
| 3 | operator | check the fingerprint and the request, reissue the account and install it | `nsc csr process-id-change-request --in A-change.jwt [--fingerprint <hex>] [--max-age 24h] [--clock-skew 2m]` |
| 4 | operator | deploy the account, and export it for the owner if they can't pull it | `nsc push -a A`, `nsc describe account -n A --raw -o A.jwt` |
| 5 | owner | update the local store | `nsc pull`, or `nsc import account --file A.jwt --overwrite` |
| 6 | owner | at their own pace, move users and import tokens to the new signing key | `nsc edit user --resign`, `nsc generate activation`; see the post-quantum migration guide |
| 7 | owner, then operator | remove the old identity key, once nothing depends on it | `nsc edit account --rm-sk` (a change the operator reissues) |

The fingerprint of any JWT file can be printed with
`nsc describe jwt -f A-change.jwt --fingerprint`, or without nsc:
`tr -d '[:space:]' < A-change.jwt | shasum -a 256`.

`--expires`, `--max-age` and `--clock-skew` take durations such as `30m` or `1h`.
The request's window starts when it is created.

## What the request looks like

The two JWTs, decoded, with the request shown expanded inside the envelope. In
the real token `request_jwt` is the request's JWT string (`"eyJ…"`).

| Placeholder | What it is |
| --- | --- |
| `ACCOUNT_ID` | the account ID (`sub`); never changes |
| `OPERATOR_ID` | the operator's ID |
| `OLD_ID` | the account's current identity key, being replaced |
| `NEW_ID` / `NEW_PUB` | the new identity key: ID / public key |
| `SK_ID` / `SK_PUB` | the new signing key: ID / public key |

```jsonc
// ENVELOPE: signed by OLD_ID, the account's current identity
{
  "header": { "typ": "JWT", "alg": "ed25519-nkey" },   // ML-DSA-… when OLD_ID is post-quantum
  "jti": "…",
  "iat": 1797465601,                                    // when this JWT was signed: the request is signed at the same time or before (iat is whole seconds)
  "nbf": 1797465600,                                    // the request's window: the same on both JWTs
  "exp": 1797469200,
  "iss": "OLD_ID",                                      // == ACCOUNT_ID on the first rotation; verified with the key the operator has stored
  "sub": "ACCOUNT_ID",                                  // the account this is about
  "aud": "OPERATOR_ID",                                 // the operator this is for
  "nats": {
    "type": "account_id_change_envelope",
    "version": 2,                                       // jwt's format version, as in every nats JWT

    // REQUEST: signed by NEW_ID, the new identity
    "request_jwt": {
      "header": { "typ": "JWT", "alg": "ML-DSA-44" },
      "jti": "…",
      "iat": 1797465600,
      "nbf": 1797465600,                                // == envelope
      "exp": 1797469200,                                // == envelope
      "iss": "NEW_ID",
      "sub": "ACCOUNT_ID",                              // == envelope
      "aud": "OPERATOR_ID",                             // == envelope
      "nats": {
        "type": "account_id_change_request",
        "version": 2,
        "public_key": "NEW_PUB",                        // ID(NEW_PUB) == NEW_ID; verifies this JWT
        "signing_key": "SK_PUB",                        // the new signing key
        "signing_key_sig": "base64url…"                 // SK_PUB's signature over the bytes of iss (NEW_ID)
      }
    }
  }
}
```

When the current identity is post-quantum the envelope is signed with ML-DSA, and
once the identity has been rotated, its `iss` no longer equals the account ID:

```jsonc
{
  "header": { "typ": "JWT", "alg": "ML-DSA-44" },
  "iss": "OLD_ID",                                      // != ACCOUNT_ID
  "sub": "ACCOUNT_ID",
  "aud": "OPERATOR_ID",
  "nats": { "type": "account_id_change_envelope", "version": 2, "request_jwt": "eyJ…" }
}
```

The envelope carries no public key: the operator verifies it only with the key it
already has for the account. The request carries the new identity's full public
key, because a post-quantum `iss` is only an ID; the operator checks that the
key's ID is the `iss` before verifying the signature with it.

## What the operator checks

nsc checks the following, and rejects the request if anything is unexpected,
including fields it doesn't know.

**Before anything else**

- the operator is post-quantum
- if `--fingerprint` is given, it equals the hex SHA-256 of the token

**The envelope**

- its type is `account_id_change_envelope`
- `sub` is an account in the operator's store
- `iss` is that account's current identity (`PrincipalID`), and the signature
  verifies with the identity public key **the operator has stored**, never with a
  key taken from the request
- `aud` is this operator's ID
- the window: `nbf` and `exp` are present, `exp - nbf` is no longer than the
  operator's maximum age (default 24h), and now is between `nbf` and `exp`, with
  an allowance for clock skew (default 2m). Both values are the operator's to set.

**The request**

- its type is `account_id_change_request`, and there is exactly one inside the
  envelope
- `sub`, `aud`, `nbf` and `exp` are the same as the envelope's
- `public_key` is a post-quantum account key whose ID is `iss`, and the request's
  signature verifies with it
- `signing_key` is a post-quantum account key, and `signing_key_sig` verifies with
  it over the bytes of `iss`

**The new keys**

- the new identity differs from the current identity and is not already a
  signing key of the account
- the new signing key differs from the new identity and from the current
  identity, and is not already a signing key of the account

**The result**

- the operator builds the new account from its own stored copy: the new identity,
  the new signing key (unscoped), and the old identity as a signing key unless
  strict signing key usage is on (for the account or the operator, as the
  operator has them)
- `Validate` passes on the result

## Keeping existing users running

Unless the account uses strict signing key usage, the old identity key signed
users, callouts and import tokens, so it stays on as a signing key of the account
and they keep working after the change. The owner moves them to the new signing
key at their own pace, and removes the old key in a later, separate step once
nothing depends on it (step 7).

Under strict signing key usage the identity key never signed users, so there is
nothing to keep: the old key is not added. The new signing key is there to sign
users.

The request doesn't carry a choice about this; the rule above decides it.
Processing a request never changes strict signing key usage: it only reads the
current setting.

## Ending the classical keys

The old Ed25519 identity key stays valid as a signing key until the owner removes
it in step 7, which is the end of the migration for that account. An operator can
enforce post-quantum only earlier with nats-server's `allowed_algorithms`; see
[Enforcing post-quantum only](pq-migration-notes.md#enforcing-post-quantum-only)
in the post-quantum migration guide.

## Design notes

These are the issues considered while designing the request, and why it is shaped
the way it is.

**The request carries no account configuration.** If the operator installed an
account JWT supplied by the owner, the owner could change more than the key: drop
revocations, add signing keys or exports, or undo the operator's later changes
from a stale copy. The operator reissues its own copy instead, so the request only
needs to prove the key change. The new signing key is the one addition, and it is
added unscoped.

**The request is not an account JWT.** A minimal account JWT signed by its own new
key would be a valid-looking account whose limits, exports and revocations are
whatever its creator put in it. A tool that accepts account JWTs signed by the
account's own key could take it as a real account. Generic JWTs with their own
types can't be mistaken for one.

**Each new key signs.** Listing a new public key proves nothing about who holds
it; a mistyped or substituted key would leave the account controlled by nobody,
or by someone else. The new identity signs the request, and the new signing key
signs the request's issuer, the new identity it will serve. The envelope's
signature covers the whole request, so the request can't be paired with a
different envelope.

**The request is bound to the current identity, not to a stored account JWT.**
Binding it to a digest of the deployed account JWT would fail whenever the owner's
copy is out of date. The current identity is what the change depends on, and both
sides have it: once the operator applies the request, the identity has changed
and the same request no longer matches.

**Rotating back is not a practical replay.** Rotating back to an earlier key is
refused while that key is still a signing key, and the signing key the earlier
request added blocks that request from applying again. A replay is possible only
if both have since been removed and the request is still within its window; it
then only repeats a change the owner signed. A post-quantum account never returns
to an Ed25519 identity: the tooling refuses the downgrade (jwt itself would allow
it, so other tooling must refuse it too). nsc keeps no history of former keys.

**Possession is not identity.** The request proves the sender holds the keys; it
doesn't prove who the sender is. If the current key were stolen, a thief could
send a request too. That's why the operator combines the request with a trusted
channel, and confirms the fingerprint of the exact request rather than "a request
was sent".

**The fingerprint is a hash of the token.** A JWT's `jti` doesn't cover the
claims' `nats` payload, where the new keys are, so two different requests can
share one. The SHA-256 of the token, with surrounding whitespace trimmed, changes
with any change, survives email line endings, and anyone can compute it.

**One window for both JWTs, and the operator decides how long.** Both JWTs carry
the same `nbf` and `exp`, so neither outlives the other and they can't be mixed
from different requests. A request without a window is refused, and the operator
sets the maximum age and the clock skew it accepts, to fit its own process. `iat`
is whole seconds and differs slightly between the two JWTs, which is fine.

**The version is jwt's.** `nats.version` is the jwt format version, set by the
jwt library on every nats JWT. The request's own format is identified by its
types; a versioned request format can be added later if the format changes.

**There is no `--force`.** A lost or compromised identity key is an incident, not
a planned rotation. A command that changed an account's identity without proof
from its current key would be a ready-made tool for taking accounts over, so nsc
doesn't provide one; recovery is the operator's own process.

**This replaces nsc's account rotation request.** In a managed store,
`nsc reissue account` wrote a request that listed the new public key without
proving anyone held it, and its `--force` let the owner skip the current key's
signature. That request and the `--request`, `--expires` and `--force` flags of
`reissue account` are removed; no service consumed the format. In a managed store
`reissue account` now refuses and points to `nsc csr create-id-change-request`.
