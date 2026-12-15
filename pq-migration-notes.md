# Moving an nsc environment to post-quantum keys

This guide moves an existing Ed25519 environment to post-quantum (ML-DSA) keys
with nsc, one level at a time: the operator, then accounts, then users. Every
step keeps the environment working. Old keys are removed only at the end, once
nothing depends on them.

> **Note:** this requires a nats-server with ML-DSA support. The post-quantum
> operator JWT from step 1 is the first thing the servers must verify, so upgrade
> the servers before deploying it. Accounts and users can stay Ed25519 under a
> post-quantum operator and move later, one step at a time.

## New environments

New environments default to ML-DSA-44 keys. With no `--alg`, the operator, the
system account, accounts, users and signing keys made with `--sk generate` are
all ML-DSA-44:

```
nsc add operator -n <operator> --sys
nsc add account -n <account>
nsc add user -a <account> -n <user>
```

Change this with `--alg`: `mldsa65` or `mldsa87`, or `ed25519` for a classical
key.

Note that if the operator tree is on Ed25519, new accounts and users default to
Ed25519 too: a key follows the algorithm of its signer, and an Ed25519 key can't
sign a post-quantum account or user (`--alg mldsa44` there is refused). The
migration below moves such a tree, top down.

Users get ML-DSA keys by default, so their clients must support post-quantum
users (see Client support). For a client that doesn't yet, create that user with
`--alg ed25519`: an Ed25519 user signed by an ML-DSA account key is valid, and
can be given a post-quantum key later with `nsc reissue user`.

## Re-sign and reissue: migrating to post-quantum identities

Moving operators, accounts, users and activations to post-quantum keys can be
disruptive: a JWT is only valid while the key that signed it is trusted, so
changing a key at once affects every JWT it signed and every client that relies
on them. Re-sign and reissue split the move into
steps, so the system keeps running while each identity is upgraded when you are
ready:

- **re-sign** changes only the issuer: the JWT is signed again by another key
  of its parent, such as a post-quantum signing key. The entity's key, ID and
  claims are unchanged, so nothing that refers to it changes.
- **reissue** gives an entity a post-quantum key of its own. With
  `--convert-to-signing-key`, the old identity key stays as a signing key, so
  any artifacts issued with it (accounts, users, activations) stay valid until
  you re-sign them.

| | re-sign (`edit … --resign`) | reissue (`reissue …`) |
| --- | --- | --- |
| key | unchanged | new key |
| ID | unchanged | operator, user: new; account: unchanged (see below) |
| what changes | the issuer (`-K`) and the signature | the entity's own key |
| claims | unchanged | unchanged |

What a reissue does to the ID depends on the entity:

- **operator and user**: the ID comes from the key, so a new key is a new ID.
- **account**: the existing ID is preserved. The account keeps its original
  identity because the nats-server references it internally. The new key is
  recorded in the account JWT as its principal key, and everything that refers
  to the account by its ID keeps working.

New accounts get an ID from their own key, which by default is ML-DSA-44 (an
`APQ2…` ID).

Re-signing is available as `nsc edit account --resign` and
`nsc edit user --resign`. Reissuing is available as `nsc reissue operator`,
`nsc reissue account` and `nsc reissue user`.

## Before you start

- **Back up the environment**: `nsc backup`.
- **Servers** must support ML-DSA before any post-quantum JWT is deployed.
- **Clients**: users keep their Ed25519 keys until step 6, so clients are only
  affected there (see Client support).
- **Check after every step** with `nsc validate -A`. Without `-A`, validate only
  checks the current account.

### The JWTs in this guide

Each step below ends with the decoded JWTs it changes (header, then payload),
from a store with an operator O, an account A with a scoped signing key (role
`svc`), a user `u` signed by A's principal key and a user `s` signed by the
scoped key. Keys are shortened to their first six and last four characters.
An ML-DSA public key is about 2,100 characters, so `sub` and `iss` hold a short
ID derived from it (`OPQ2…`, `APQ2…`, `UPQ2…`), and `public_key` and
`signing_keys` hold the full key.

Before the migration, every JWT is signed with Ed25519:

<details><summary>operator O JWT</summary>

```json
{"typ": "JWT", "alg": "ed25519-nkey"}
{
  "jti": "5GXCZU…RYQQ",
  "iat": 1797364066,
  "iss": "OB2KRE…CQIU",
  "name": "O",
  "sub": "OB2KRE…CQIU",
  "nats": {
    "signing_keys": [
      "OBD5UV…XAZI"
    ],
    "type": "operator",
    "version": 2
  }
}
```

</details>

<details><summary>account A JWT</summary>

```json
{"typ": "JWT", "alg": "ed25519-nkey"}
{
  "jti": "ZAVTD3…ZFWA",
  "iat": 1797364066,
  "iss": "OB2KRE…CQIU",
  "name": "A",
  "sub": "ACKMFA…DDQI",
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
        "key": "AA3F2H…SJ4Q",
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

</details>

<details><summary>user u JWT</summary>

```json
{"typ": "JWT", "alg": "ed25519-nkey"}
{
  "jti": "APC25P…XYCA",
  "iat": 1797364066,
  "iss": "ACKMFA…DDQI",
  "name": "u",
  "sub": "UBQ2U4…WV7C",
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

</details>

<details><summary>user s JWT</summary>

```json
{"typ": "JWT", "alg": "ed25519-nkey"}
{
  "jti": "W7ILQG…BAFQ",
  "iat": 1797364066,
  "iss": "AA3F2H…SJ4Q",
  "name": "s",
  "sub": "UCQDIW…7JYX",
  "nats": {
    "pub": {},
    "sub": {},
    "issuer_account": "ACKMFA…DDQI",
    "type": "user",
    "version": 2
  }
}
```

</details>

## Step 1: the operator

```
# give the operator a new ML-DSA identity key, keeping the old one as a signing key
nsc reissue operator --alg mldsa44 --convert-to-signing-key
# add a new ML-DSA signing key, used to re-sign accounts in step 2
nsc edit operator --sk generate --alg mldsa44
```

- The operator gets a new ML-DSA identity key. `--alg` is required: without it
  the operator is reissued with a new key of its current algorithm.
- `--convert-to-signing-key` keeps the old identity key as an operator signing
  key, so accounts it signed stay valid and nothing else needs to be deployed.
  Without it, nsc re-signs those accounts locally, and servers cut them off until
  each re-signed account JWT is pushed.
- The second command adds a post-quantum operator signing key, used to re-sign
  accounts in step 2.

Deploy the new operator JWT. A server picks up an operator identity change on
restart; a configuration reload refuses it.

After this step, the operator JWT is signed with ML-DSA and has a new ID; the
old identity key and the new signing key are both signing keys:

<details><summary>operator O JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "IVRC6X…KDSQ",
  "iat": 1797364066,
  "iss": "OPQ2RV…NJ6Q",
  "name": "O",
  "sub": "OPQ2RV…NJ6Q",
  "nats": {
    "public_key": "OPQ2BC…P4IQ",
    "signing_keys": [
      "OBD5UV…XAZI",
      "OB2KRE…CQIU",
      "OPQ2AL…YR4Q"
    ],
    "type": "operator",
    "version": 2
  }
}
```

</details>

## Step 2: re-sign accounts with the post-quantum operator key

```
nsc edit account -n <account> --resign -K <operator pq signing key>
```

The account keeps its key and its ID; only its signer changes. `-K` must be a
current key of the operator: an operator signing key, or the operator identity
key unless the operator requires signing keys. Push each account JWT.

After this step, only the issuer of the account changes:

<details><summary>account A JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "S2R4C4…YTGQ",
  "iat": 1797364066,
  "iss": "OPQ2QS…H5LA",
  "name": "A",
  "sub": "ACKMFA…DDQI",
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
        "key": "AA3F2H…SJ4Q",
        "role": "svc",
        "template": {
          "pub": {
            "allow": [
              "a.>"
            ]
          },
          "sub": {},
          "subs": -1,
          "data": -1,
          "payload": -1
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

</details>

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
  key, so users it signed stay valid. Without it, those users fail
  authentication; nsc warns, and `nsc validate -A` lists them. To recover, add
  the old principal public key back: `nsc edit account -n <account> --sk <old
  principal public key>`.
- Under strict signing key usage, `--convert-to-signing-key` is not allowed:
  move users signed by the principal key to an account signing key first.

Push each account JWT. If the system account is reissued, update
`resolver_preload` in the server configuration with its new JWT.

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

<details><summary>account A JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "S2R4C4…YTGQ",
  "iat": 1797364066,
  "iss": "OPQ2QS…H5LA",
  "name": "A",
  "sub": "ACKMFA…DDQI",
  "nats": {
    "public_key": "APQ2AE…O3IQ",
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
        "key": "AA3F2H…SJ4Q",
        "role": "svc",
        "template": {
          "pub": {
            "allow": [
              "a.>"
            ]
          },
          "sub": {},
          "subs": -1,
          "data": -1,
          "payload": -1
        },
        "description": ""
      },
      "ACKMFA…DDQI"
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

</details>

## Step 4: post-quantum account signing keys

For each Ed25519 scoped signing key, add a post-quantum copy with the same scope:

```
nsc edit signing-key -a <account> --copy <old scoped key or role> --role <new role> --alg mldsa44
```

The copy gets the same permissions, limits and description. For unscoped
signing keys, add a new one:

```
nsc edit account -n <account> --sk generate --alg mldsa44
```

A role names one signing key, so the copy needs a role no other key uses
(`--role`); here `svc` is copied as `svc-pq`. Where a role is held by several keys
(possible through plain edits), `-K <role>` and `--sk <role>` are refused: pass
the key's public key or ID instead.

After this step, the scoped key has a post-quantum copy with the same template:

<details><summary>account A JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "S2R4C4…YTGQ",
  "iat": 1797364066,
  "iss": "OPQ2QS…H5LA",
  "name": "A",
  "sub": "ACKMFA…DDQI",
  "nats": {
    "public_key": "APQ2AE…O3IQ",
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
        "key": "AA3F2H…SJ4Q",
        "role": "svc",
        "template": {
          "pub": {
            "allow": [
              "a.>"
            ]
          },
          "sub": {},
          "subs": -1,
          "data": -1,
          "payload": -1
        },
        "description": ""
      },
      "ACKMFA…DDQI",
      {
        "kind": "user_scope",
        "key": "APQ2BL…ZGOA",
        "role": "svc-pq",
        "template": {
          "pub": {
            "allow": [
              "a.>"
            ]
          },
          "sub": {},
          "subs": -1,
          "data": -1,
          "payload": -1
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

</details>

## Step 5: re-sign users with post-quantum keys

```
nsc edit user -a <account> -n <user> --resign -K <account pq key or role>
```

The user keeps its key; its JWT is now signed by a post-quantum key. Re-sign a
user signed by a scoped key with its post-quantum copy from step 4 (for example
`-K svc-pq`), so it keeps the same scope. A user with its own permissions can't
move to a scoped key. Moving a scoped user to an unscoped key is allowed, but
nsc warns: the scope no longer applies, and a user with no permissions of its
own gets full access to the account.

nsc rewrites the user's creds file. Distribute it. The old JWT stays valid as
long as its signer is still a key of the account, so clients can switch over
at their own pace.

After this step, only the issuers change. The account ID is no longer the key
that signs, so every user names its account in `issuer_account`:

<details><summary>user u JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "TQUMTT…XXFQ",
  "iat": 1797364066,
  "iss": "APQ2QY…XOTA",
  "name": "u",
  "sub": "UBQ2U4…WV7C",
  "nats": {
    "pub": {},
    "sub": {},
    "subs": -1,
    "data": -1,
    "payload": -1,
    "issuer_account": "ACKMFA…DDQI",
    "type": "user",
    "version": 2
  }
}
```

</details>

<details><summary>user s JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "UYGIOH…N54A",
  "iat": 1797364066,
  "iss": "APQ2RJ…L2LA",
  "name": "s",
  "sub": "UCQDIW…7JYX",
  "nats": {
    "pub": {},
    "sub": {},
    "issuer_account": "ACKMFA…DDQI",
    "type": "user",
    "version": 2
  }
}
```

</details>

## Step 6: give users a post-quantum key (optional)

```
nsc reissue user -a <account> -n <user>
```

Users signed by an ML-DSA key may stay Ed25519; this step is only needed for
post-quantum user keys. Check client support first (see Client support).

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

<details><summary>user u JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "4DYORN…HA4Q",
  "iat": 1797364066,
  "iss": "APQ2QY…XOTA",
  "name": "u",
  "sub": "UPQ2RU…RPIA",
  "nats": {
    "pub": {},
    "sub": {},
    "subs": -1,
    "data": -1,
    "payload": -1,
    "public_key": "UPQ2BU…W5CQ",
    "issuer_account": "ACKMFA…DDQI",
    "type": "user",
    "version": 2
  }
}
```

</details>

<details><summary>user s JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "V3U2RR…G4EA",
  "iat": 1797364066,
  "iss": "APQ2RJ…L2LA",
  "name": "s",
  "sub": "UPQ2QV…GBTA",
  "nats": {
    "pub": {},
    "sub": {},
    "public_key": "UPQ2BT…XWUQ",
    "issuer_account": "ACKMFA…DDQI",
    "type": "user",
    "version": 2
  }
}
```

</details>

## Step 7: remove the old Ed25519 keys

Once every account and user has been re-signed:

```
nsc edit account -n <account> --rm-sk <old key>
nsc edit operator --rm-sk <old key>
```

Remove the old principal keys kept by `--convert-to-signing-key`, and the old
signing keys. Once the change is deployed, anything a removed key signed is no
longer authorized: an account or user whose JWT was issued by a removed key
fails, since its issuer is no longer a key of the operator or account. JWTs
signed by the post-quantum keys are not affected. nsc warns when accounts or
users are still signed by a removed key; run `nsc validate -A` before deploying.

After this step, only ML-DSA keys are left:

<details><summary>operator O JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "IVRC6X…KDSQ",
  "iat": 1797364066,
  "iss": "OPQ2RV…NJ6Q",
  "name": "O",
  "sub": "OPQ2RV…NJ6Q",
  "nats": {
    "public_key": "OPQ2BC…P4IQ",
    "signing_keys": [
      "OPQ2AL…YR4Q"
    ],
    "type": "operator",
    "version": 2
  }
}
```

</details>

<details><summary>account A JWT</summary>

```json
{"typ": "JWT", "alg": "ML-DSA-44"}
{
  "jti": "S2R4C4…YTGQ",
  "iat": 1797364066,
  "iss": "OPQ2QS…H5LA",
  "name": "A",
  "sub": "ACKMFA…DDQI",
  "nats": {
    "public_key": "APQ2AE…O3IQ",
    "limits": {
      "subs": -1,
      "data": -1,
      "payload": -1,
      "imports": -1,
      "exports": -1,
      "wildcards": true,
      "conn": -1,
      "leaf": -1,
      "streams": -1,
      "consumer": -1,
      "max_ack_pending": -1,
      "mem_max_stream_bytes": -1,
      "disk_max_stream_bytes": -1
    },
    "signing_keys": [
      {
        "kind": "user_scope",
        "key": "APQ2BL…ZGOA",
        "role": "svc-pq",
        "template": {
          "pub": {
            "allow": [
              "a.>"
            ]
          },
          "sub": {},
          "subs": -1,
          "data": -1,
          "payload": -1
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

</details>

The account ID (`sub`, `ACKMFA…DDQI`) stays: it is the account's identity, not a key the
account signs with.

## Client support

A post-quantum user signs the server's connect nonce with the client
authentication context. A client library that signs it like an Ed25519 nonce is
refused with `Authorization Violation`. `nsc tool` does this correctly. Check
each client library before giving users post-quantum keys, in a new environment
or in step 6.

## After the migration

`nsc validate -A` reports no issues, `nsc describe` shows ML-DSA keys for the
operator, every account principal, the signing keys and (after step 6) the
users, and clients connect with the creds distributed in steps 5 and 6.
