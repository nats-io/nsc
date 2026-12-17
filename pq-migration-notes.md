# Migrating to Post-Quantum NKeys

A large enough quantum computer could forge Ed25519 signatures, and with them any
NATS JWT or login. Post-quantum (ML-DSA, NIST's post-quantum signature standard)
keys keep the operator → account → user trust chain unforgeable before that
becomes possible.

Creating a new environment is straightforward: new environments use ML-DSA-44
for every identity. Migrating an existing Ed25519 operator tree is an incremental
process, and nsc provides the tools for it. Upgrade the operator first, then
accounts, then users. Every step keeps the environment working, and some steps
are opt-in so you can verify each one before moving on. In a final step, all
classic Ed25519 keys are removed.

> **Note:** this guide covers nsc. The migration needs a nats-server with ML-DSA
> support; for how to deploy operator and account JWTs and when servers need a
> restart, see the nats-server documentation and release notes. Accounts and
> users can stay Ed25519 under a post-quantum operator and move later, one step
> at a time.

## Choosing keys

By default nsc follows the keys already in place. In a new environment
everything gets ML-DSA-44 keys. New accounts follow the operator's identity key,
so they are post-quantum once the operator is; signing keys follow the identity
key of the operator or account they belong to; users follow the key that signs
them, and stay Ed25519 under an Ed25519 key, since a classical key can't sign a
post-quantum entity. Pass `--alg` (`mldsa44`, `mldsa65`, `mldsa87` or
`ed25519`) to choose, and `-K` to choose the signing key.

A user signed by a post-quantum account key is post-quantum by default, so its
client must support post-quantum users; a user of an
Ed25519 account is Ed25519. For a client that doesn't support post-quantum users
yet, add the user to a post-quantum account with `--alg ed25519`: an Ed25519
user signed by an ML-DSA key is valid, and can get a post-quantum key later with
`nsc reissue user`.

## The migration at a glance

The migration works top down, because an Ed25519 key can't sign a post-quantum
entity: the operator first, so it can sign post-quantum accounts; then accounts,
so they can sign post-quantum users; then users. Each level moves in two parts:
its JWTs are re-signed by a post-quantum key of its parent, then it gets a
post-quantum identity of its own (the operator has no parent, so it only gets
the identity). Old keys stay until the end, so every JWT already deployed keeps
working until it has been replaced.

| Step | What | Command |
| --- | --- | --- |
| 0 | back up the environment, and check it is valid before changing anything | `nsc backup`, `nsc validate -A` |
| 1 | the operator identity is upgraded to post-quantum, with a post-quantum signing key | `nsc reissue operator`, `nsc edit operator --sk generate` |
| 2 | accounts are re-signed by the post-quantum operator key | `nsc edit account --resign` |
| 3 | accounts get a post-quantum identity key | `nsc reissue account` |
| 4 | accounts get post-quantum signing keys | `nsc edit signing-key --copy`, `nsc edit account --sk generate` |
| 5 | users are re-signed by the post-quantum account keys, and activation tokens are replaced | `nsc edit user --resign`, `nsc generate activation` |
| 6 | users get a post-quantum key (optional) | `nsc reissue user` |
| 7 | the old Ed25519 keys are removed | `nsc edit account --rm-sk`, `nsc edit operator --rm-sk` |

After each step, check it with `nsc validate -A`, then deploy. Until step 7 the
environment is mixed: Ed25519 and post-quantum keys are both trusted, and
clients can move over at their own pace. Steps 1 to 5 need no client library
changes, only the rewritten creds from step 5 before step 7; step 6 needs clients
that support post-quantum users.

## Re-sign and reissue: migrating to post-quantum identities

Moving operators, accounts, users and activations to post-quantum keys can be
disruptive: a JWT is only valid while the key that signed it is trusted, so
changing a key at once affects every JWT it signed and every client that relies
on them. Re-sign and reissue split the move into
steps, so the system keeps running while each identity is upgraded when you are
ready:

- **re-sign** changes only the issuer: the JWT is signed again (issued) by another key
  of its parent, such as a post-quantum signing key. The entity's key, ID and
  claims are unchanged, so nothing that refers to it changes.
- **reissue** gives an entity a post-quantum key of its own. With
  `--convert-to-signing-key`, the old identity key stays as a signing key, so
  any artifacts issued with it (accounts, users, activations) stay valid until
  you re-sign or replace them.

| | re-sign (`edit … --resign`) | reissue (`reissue …`) |
| --- | --- | --- |
| key | unchanged | new key |
| ID | unchanged | operator, user: new; account: unchanged (see below) |
| what changes | the issuer (`-K`) and the signature | the entity's own key |
| claims | unchanged | unchanged |

What a reissue does to the identity depends on the entity:

- **operator and user**: the identity is the key, so a new key is a new
  identity (a new ID).
- **account**: the identity is preserved. The account keeps its original ID
  because the nats-server references it internally; the new key is recorded in
  the account JWT as its principal key, and everything that refers to the
  account by its ID keeps working.

> **Note:** new accounts have a post-quantum identity. Once the operator is
> post-quantum (step 1), a new account's identity is its own ML-DSA-44 key, so
> its ID is an `APQ2…` ID; only existing accounts keep an Ed25519 ID after a
> reissue.

Re-signing is available as `nsc edit account --resign` and
`nsc edit user --resign`. Reissuing is available as `nsc reissue operator`,
`nsc reissue account` and `nsc reissue user`.

## Before you start

- **Back up the environment**: `nsc backup`.
- **Servers**: the migration needs a nats-server with ML-DSA support. For how to
  deploy operator and account JWTs and when servers need a restart, see the
  nats-server documentation and release notes.
- **Clients**: users keep their Ed25519 keys until step 6, so clients are only
  affected there. A client that connects with a post-quantum user key must
  support post-quantum users: check your client's support before giving its user
  a post-quantum key (you may have to rebuild the client with a newer NATS
  library).
- **Check after every change** with `nsc validate -A`. Without `-A`, validate
  only checks the current account. An issue marked `!` blocks; fix it before
  deploying.

### The JWTs in this guide

Each step shows how the JWTs it changes are decoded, and then a diff of the
decoded JWT after each command. They come from a store with an operator O, an
account A with a scoped signing key (role `svc`), a user `u` signed by A's
principal key and a user `s` signed by the scoped key. To decode a JWT, pipe it
from nsc to the [`jwt` CLI](https://github.com/PennockTech/jwt), which annotates
each key with its type and algorithm:

```
nsc describe operator --raw | jwt decode -c -
nsc describe account -n <account> --raw | jwt decode -c -
nsc describe user -a <account> -n <user> --raw | jwt decode -c -
```

In the output shown here, keys are shortened to their first six and last four
characters, and the decode warnings are left out. `…` marks lines left out:
`jti` and `iat`, unchanged lines in diffs, and the default limits (`-1`) that
nsc fills in when it re-encodes a JWT. An ML-DSA
public key is about 2,100 characters, so the JWT carries two forms of it:

- `sub`, `iss` and `issuer_account` hold the short ID derived from the key.
- `nats.public_key` holds the entity's own full key, from which its ID (`sub`)
  is derived; a reissued account keeps its old ID in `sub` instead. Ed25519
  entities don't have one.
- `nats.signing_keys` (and the `key` of a scoped signing key) hold the full
  public keys, not IDs. A JWT signed by one of them names its ID in `iss`;
  `jwt decode` shows each full key's ID next to it.

> **Tip:** how to read a post-quantum nkey:
>
> ```
> O PQ 2 Q 6CPDWYZ…        OPQ2Q6CPDWYZ…  an operator ID (ML-DSA-44)
> │ │  │ │
> │ │  │ └─ Q or R: an ID (sub, iss) · A or B: a full public key (public_key)
> │ │  └─── algorithm: 2 = ML-DSA-44 · 3 = ML-DSA-65 · 5 = ML-DSA-87
> │ └────── PQ: post-quantum
> └──────── role: O operator · A account · U user
> ```
>
> A seed adds an `S` in front (`SOPQ2…`). An Ed25519 key is just its role letter
> (`O…`, `A…`, `U…`), and is its own ID.

Before the migration, every JWT is signed with Ed25519.

## Step 1: the operator

Look at the operator first:

```
nsc describe operator --raw | jwt decode -c -
```

```jsonc
// JOSE header
{
  "typ": "JWT",
  "alg": "ed25519-nkey"  // EdDSA, NATS JWT v2: NATS Ed25519 nkey signature
}
// JWT claims
{
  …
  "iss": "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
  "name": "O",
  "sub": "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
  "nats": {
    "signing_keys": [
      "OALL3K…O7J3"  // nkey: operator public key (Ed25519)
    ],
    "type": "operator",
    "version": 2
  }
}
```

Give the operator a new ML-DSA identity key, keeping the old one as a signing
key:

```
nsc reissue operator --alg mldsa44 --convert-to-signing-key
```

- `--alg` is required: without it the operator is reissued with a new key of its
  current algorithm.
- `--convert-to-signing-key` keeps the old identity key as an operator signing
  key, so accounts it signed stay valid and no account has to be re-signed.
  Without it, nsc re-signs those accounts locally, and each re-signed account
  JWT must be deployed before the new operator JWT.

The JWT is now signed with ML-DSA; the operator has a new ID (`sub`, `iss`), its
full ML-DSA key is in `public_key`, and the old identity key is a signing key:

```diff
   "typ": "JWT",
-  "alg": "ed25519-nkey"  // EdDSA, NATS JWT v2: NATS Ed25519 nkey signature
+  "alg": "ML-DSA-44"  // ML-DSA, RFC 9964
 }
…
 {
-  "iss": "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
+  "iss": "OPQ2Q3…Z4WA",  // nkey: operator ID (ML-DSA-44, hash of the public key)
   "name": "O",
-  "sub": "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
+  "sub": "OPQ2Q3…Z4WA",  // nkey: operator ID (ML-DSA-44, hash of the public key)
   "nats": {
+    "public_key": "OPQ2BC…DQGQ",  // nkey: operator public key (ML-DSA-44), ID OPQ2Q3…Z4WA
     "signing_keys": [
       "OALL3K…O7J3",  // nkey: operator public key (Ed25519)
+      "ODYGB3…SJRQ"  // nkey: operator public key (Ed25519)
     ],
```

Add a new ML-DSA signing key, used to re-sign accounts in step 2:

```
nsc edit operator --sk generate --alg mldsa44
```

```diff
       "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
+      "OPQ2BB…LZOA"  // nkey: operator public key (ML-DSA-44), ID OPQ2Q6…5YVA
```

Check the change before deploying it:

```
nsc validate -A
```

## Step 2: re-sign accounts with the post-quantum operator key

```
nsc edit account -n <account> --resign -K <operator pq signing key>
```

The account keeps its key and its ID; only its signer changes. `-K` must be a
current key of the operator: an operator signing key, or the operator identity
key unless the operator requires signing keys.

The account before the migration:

```
nsc describe account -n A --raw | jwt decode -c -
```

```jsonc
// JOSE header
{
  "typ": "JWT",
  "alg": "ed25519-nkey"  // EdDSA, NATS JWT v2: NATS Ed25519 nkey signature
}
// JWT claims
{
  …
  "iss": "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
  "name": "A",
  "sub": "ADMUSF…7U2O",  // nkey: account public key (Ed25519)
  "nats": {
    "limits": {
      "subs": -1,
      "data": -1,
      "payload": -1,
      "imports": -1,
      "exports": -1,
      "wildcards": true,
      "conn": -1,
      "leaf": -1
    },
    "signing_keys": [
      {
        "kind": "user_scope",
        "key": "AC637Q…45I7",  // nkey: account public key (Ed25519)
        "role": "svc",
        "template": {
          "pub": {
            "allow": [
              "a.>"
            ]
          },
          "sub": {}
        },
        "description": ""
      }
    ],
    "default_permissions": {
      "pub": {},
      "sub": {}
    },
    "authorization": {},
    "type": "account",
    "version": 2
  }
}
```

After this step, only the issuer of the account changes:

```diff
   "typ": "JWT",
-  "alg": "ed25519-nkey"  // EdDSA, NATS JWT v2: NATS Ed25519 nkey signature
+  "alg": "ML-DSA-44"  // ML-DSA, RFC 9964
 }
…
 {
-  "iss": "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
+  "iss": "OPQ2Q6…5YVA",  // nkey: operator ID (ML-DSA-44, hash of the public key)
   "name": "A",
```

Check the change before deploying it:

```
nsc validate -A
```

## Step 3: give accounts a post-quantum key

```
nsc reissue account -n <account> --convert-to-signing-key
```

Requires a post-quantum operator (step 1).

- The account ID does not change, so imports, exports and user JWTs still refer
  to the same account.
- The account gets a new ML-DSA principal key (ML-DSA-44 by default; `--alg`
  selects `mldsa65` or `mldsa87`).
- `--convert-to-signing-key` keeps the old principal key as an account signing
  key, so users and activation tokens it signed stay valid. Without it, those
  users fail authentication and those imports stop working; nsc warns about the
  users and `nsc validate -A` lists them, but neither reports the imports. To
  recover, add the old principal public key back: `nsc edit account -n
  <account> --sk <old principal public key>`.
- Under strict signing key usage, `--convert-to-signing-key` is not allowed:
  move users signed by the principal key to an account signing key first.

**Managed stores.** An account owner without the operator key can't reissue
the account directly. `reissue account` writes a rotation request instead:

```
nsc reissue account -n <account> -o <account>-rotation.jwt --expires 1h
```

The new key is stored locally and the account is unchanged until the operator
applies the request in its store:

```
nsc reissue account -n <account> --request <account>-rotation.jwt [--convert-to-signing-key]
```

After this step, the account keeps its ID; the new key is its principal key,
and the old identity key is a signing key:

```diff
   "nats": {
+    "public_key": "APQ2AP…RVWA",  // nkey: account public key (ML-DSA-44), ID APQ2QM…A2SA
     "limits": {
…
         "description": ""
       },
+      "ADMUSF…7U2O"  // nkey: account public key (Ed25519)
     ],
```

Check the change before deploying it:

```
nsc validate -A
```

## Step 4: post-quantum account signing keys

An account has two kinds of signing keys. An unscoped signing key is listed as
a plain key in `signing_keys` and signs users with their own permissions. A
scoped signing key is listed as an object (`"kind": "user_scope"`) with a `role`
and a permission `template`: a user it signs gets the template's permissions and
limits as defined in the account JWT, and can't have any of its own. `jwt decode` labels the scoped key's
`key` an "account public key", as it is the same kind of nkey; the object around
it is what makes it scoped.

Users signed by a scoped signing key must be re-signed (step 5) by a key with
the same permissions, or their permissions change. So for each Ed25519 scoped
signing key, duplicate its role with a post-quantum key that gets a copy of its
scope:

```
nsc edit signing-key -a <account> --copy <old scoped key or role> --role <new role> --alg mldsa44
```

The new key gets a copy of the scope's permissions, limits and description.
The two scopes are independent: editing one later doesn't change the other, so
make any change to both until the old key is removed in step 7. For unscoped
signing keys, add a new one:

```
nsc edit account -n <account> --sk generate --alg mldsa44
```

A role names one signing key, so the copy needs a role no other key uses
(`--role`); here `svc` is copied as `svc-pq`. Where a role is held by several keys
(possible through plain edits), `-K <role>` and `--sk <role>` are refused: pass
the key's public key or ID instead.

After the copy, the scoped key has a post-quantum copy of its template:

```diff
       "ADMUSF…7U2O",  // nkey: account public key (Ed25519)
+      {
+        "kind": "user_scope",
+        "key": "APQ2BW…2WTA",  // nkey: account public key (ML-DSA-44), ID APQ2RA…6P3Q
+        "role": "svc-pq",
+        "template": {
+          "pub": {
+            "allow": [
+              "a.>"
+            ]
+          },
+          "sub": {},
…
+        },
+        "description": ""
+      }
```

and the unscoped key:

```diff
+      "APQ2BQ…GKPA",  // nkey: account public key (ML-DSA-44), ID APQ2QS…PFLQ
```

Check the change before deploying it:

```
nsc validate -A
```

## Step 5: re-sign users with post-quantum keys

```
nsc edit user -a <account> -n <user> --resign -K <account pq key or role>
```

The user keeps its key; its JWT is now signed by a post-quantum key. Re-sign a
user signed by a scoped key with its post-quantum copy from step 4 (for example
`-K svc-pq`), so it keeps the same permissions. A user signed by an unscoped key can't
be re-signed by a scoped key: it has limits of its own (nsc sets default limits
on every unscoped user), and a scoped user can have neither permissions nor
limits. Moving a scoped user to an unscoped key is allowed, but
nsc warns: the scope no longer applies, and a user with no permissions of its
own gets full access to the account.

nsc rewrites the user's creds file. Distribute it. The old JWT stays valid as
long as its signer is still a key of the account, so clients can switch over
at their own pace.

A user before the migration:

```
nsc describe user -a A -n u --raw | jwt decode -c -
```

```jsonc
// JOSE header
{
  "typ": "JWT",
  "alg": "ed25519-nkey"  // EdDSA, NATS JWT v2: NATS Ed25519 nkey signature
}
// JWT claims
{
  …
  "iss": "ADMUSF…7U2O",  // nkey: account public key (Ed25519)
  "name": "u",
  "sub": "UDTFQH…CYJ3",  // nkey: user public key (Ed25519)
  "nats": {
    "pub": {},
    "sub": {},
    "subs": -1,
    "data": -1,
    "payload": -1,
    "type": "user",
    "version": 2
  }
}
```

After this step, only the issuers change. The account ID is no longer the key
that signs, so every user names its account in `issuer_account`:

```diff
-  "alg": "ed25519-nkey"  // EdDSA, NATS JWT v2: NATS Ed25519 nkey signature
+  "alg": "ML-DSA-44"  // ML-DSA, RFC 9964
…
-  "iss": "ADMUSF…7U2O",  // nkey: account public key (Ed25519)
+  "iss": "APQ2QS…PFLQ",  // nkey: account ID (ML-DSA-44, hash of the public key)
…
+    "issuer_account": "ADMUSF…7U2O",  // nkey: account public key (Ed25519)
```

The scoped user `s`, re-signed with `-K svc-pq`:

```diff
-  "alg": "ed25519-nkey"  // EdDSA, NATS JWT v2: NATS Ed25519 nkey signature
+  "alg": "ML-DSA-44"  // ML-DSA, RFC 9964
…
-  "iss": "AC637Q…45I7",  // nkey: account public key (Ed25519)
+  "iss": "APQ2RA…6P3Q",  // nkey: account ID (ML-DSA-44, hash of the public key)
```

### Activation tokens

There is a nuance with important implications for private exports: an account
that imports one holds an activation token, a JWT signed by one of the
exporting account's keys. Like a user JWT, the token is valid only while its
signing key belongs to the exporting account, so a token signed by an old
Ed25519 key stops working in step 7, and the server drops the import. Unlike a
user, a token can't be re-signed, and neither `--rm-sk` nor `nsc validate -A`
reports one signed by a removed key.

Replace each token now: generate a new one signed by an unscoped post-quantum
key (a scoped key can't sign activation tokens), then replace the import with
it. Skip an import whose token has expired or whose activation you revoked
(`nsc revocations list-activations`): a new token would restore the access.

```
nsc generate activation -a <exporter> -s <import subject> -t <importer> -K <unscoped account pq key> -o <token file>
nsc delete import -a <importer> -s <import subject>
nsc add import -a <importer> --token <token file>
```

`<import subject>` is the old import's subject, not its `--local-subject`, and
can be narrower than the export's; a token for the export's subject would widen
the import. Deleting the import drops its other options, so pass
`--local-subject`, `--name`, `--share` or `--allow-trace` to `add import`
again; if the old token had an expiry, give the new one an expiry with
`--expiry`. nsc keeps no record of tokens sent to importing accounts managed in
other stores: send each owner a new token, and remove the keys in step 7 only
after they deploy it. `nsc validate -A` can't check post-quantum tokens: it
warns that each one's "signature was not verified (issuer key required)", valid
or not.

Check the change before deploying it:

```
nsc validate -A
```

## Step 6: give users a post-quantum key (optional)

```
nsc reissue user -a <account> -n <user>
```

Users signed by an ML-DSA key may stay Ed25519; this step is only needed for
post-quantum user keys. Check your clients support post-quantum users first.

- The user keeps its name, claims and signer and gets a new key, which follows
  the signer's algorithm (`--alg` overrides it). A post-quantum user under an
  Ed25519 signer is refused.
- A generated key is stored and the creds file is rewritten. `--new-key <seed or
  path>` uses your own key: nsc does not store it and writes no creds file.
- Revocations are not changed. The old user key's JWT was re-signed in step 5
  by a post-quantum key, which step 7 keeps, so creds with the old key stay
  authorized until the key is revoked (`nsc revocations add-user -a <account>
  -u <old key>`) or its JWT expires. Revoke it once clients use the new creds.

After this step, each user has an ML-DSA key and a new ID:

```diff
-  "sub": "UDTFQH…CYJ3",  // nkey: user public key (Ed25519)
+  "sub": "UPQ2RM…XCWQ",  // nkey: user ID (ML-DSA-44, hash of the public key)
…
+    "public_key": "UPQ2BS…AERQ",  // nkey: user public key (ML-DSA-44), ID UPQ2RM…XCWQ
```

```diff
-  "sub": "UAN6XD…O2VE",  // nkey: user public key (Ed25519)
+  "sub": "UPQ2Q4…CFCQ",  // nkey: user ID (ML-DSA-44, hash of the public key)
…
+    "public_key": "UPQ2AJ…IGRQ",  // nkey: user public key (ML-DSA-44), ID UPQ2Q4…CFCQ
```

Check the change before deploying it:

```
nsc validate -A
```

## Step 7: remove the old Ed25519 keys

Once every account and user has been re-signed, and every activation token
replaced (step 5):

```
nsc edit account -n <account> --rm-sk <old key>
nsc edit operator --rm-sk <old key>
```

Remove the old principal keys kept by `--convert-to-signing-key`, and the old
signing keys. Once the change is deployed, anything a removed key signed is no
longer authorized: an account or user whose JWT was issued by a removed key
fails, since its issuer is no longer a key of the operator or account, and an
import whose activation token a removed key signed stops working. JWTs signed
by the post-quantum keys are not affected. nsc warns when accounts or users are
still signed by a removed key, but not activation tokens (step 5); run `nsc
validate -A` before deploying.

After this step, only ML-DSA keys are left:

```diff
-      {
-        "kind": "user_scope",
-        "key": "AC637Q…45I7",  // nkey: account public key (Ed25519)
-        "role": "svc",
-        "template": {
-          "pub": {
-            "allow": [
-              "a.>"
-            ]
-          },
-          "sub": {},
…
-        },
-        "description": ""
-      },
-      "ADMUSF…7U2O",  // nkey: account public key (Ed25519)
```

```diff
-      "OALL3K…O7J3",  // nkey: operator public key (Ed25519)
-      "ODYGB3…SJRQ",  // nkey: operator public key (Ed25519)
```

The account ID (`sub`, `ADMUSF…7U2O`) stays: it is the account's identity, not a key the
account signs with.

Check the change before deploying it:

```
nsc validate -A
```

## After the migration

`nsc validate -A` reports no issues apart from the unverified-signature warning
on post-quantum activation tokens, `nsc describe` shows ML-DSA keys for the
operator, every account principal, the signing keys and (after step 6) the
users, and clients connect with the creds distributed in steps 5 and 6.
