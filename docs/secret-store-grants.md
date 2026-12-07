# Persistent Secret Store and Signed Resolution Grants

**Status:** isolated security primitive; not yet wired into the MCP gateway.

This implementation is the next step after the process-local prototype merged in PR #138. It is intentionally separate from the gateway until its storage and authorization contract has been tested.

## Storage

- SQLite stores reference metadata, an AES-256-GCM nonce and ciphertext. Secret plaintext is never inserted into a database column.
- The AES-256 key is supplied by the operator as 32 bytes. It is not generated, persisted or recoverable from the database.
- Authenticated additional data binds ciphertext to the reference ID, tenant, organization and secret version.
- Database file permissions are restricted to the current user on platforms that support POSIX permissions.
- Schema versioning rejects unknown versions rather than guessing a migration.
- Revocation is persisted in the record.
- Use a protected local volume. SQLite WAL files and backups contain ciphertext and must receive the same access controls as the database.

## Signed grants

GrantSigner issues versioned Ed25519-signed grants. The grant binds:

- reference ID and secret version;
- tenant, organization, agent and session;
- exact tool and argument path;
- SHA-256 digest of the canonical tool request, including the opaque placeholder;
- successful authorization-attempt correlation ID;
- audience, issue/expiry timestamps and a random nonce.

The resolver receives only the Ed25519 public key. It verifies the signature and every expected scope field, checks expiry, then consumes the nonce and decrypts the secret inside a SQLite BEGIN IMMEDIATE transaction. A second use of the same grant is rejected, including concurrent attempts.

The private signing key and AES key must be stored separately from the SQLite database, ideally in a secret manager or protected runtime mount. Do not put either key in source control, the database, ordinary logs or model context. Rotate keys using an explicit operational procedure; this primitive does not yet implement key rotation or multi-key migration.

## Important boundaries

- Grant issuance must happen only after the shared policy engine has allowed the exact operation. GrantSigner.issue is a low-level primitive and does not make policy decisions.
- The caller must compute the operation digest from the exact canonical request that will be executed. Any argument mutation after grant issuance must invalidate the grant.
- The grant is audience-bound. Each execution boundary must use its own configured audience.
- SQLite serializes nonce consumption for a single database. This is not a distributed coordination mechanism for multiple independent database copies.
- The current store does not yet implement secret rotation, version migration, retention cleanup, backup encryption, KMS integration, or gateway integration.
- A host compromise can expose the runtime encryption key or plaintext while a secret is in use.
- Do not use production credentials until the MCP integration and end-to-end leakage tests are complete.

## Validation targets

Tests cover ciphertext-at-rest, restart persistence, wrong-key failure, ciphertext tampering, schema-version rejection, signature tampering, wrong signing key, scope/digest mismatch, revocation, expiry, replay and concurrent replay. These are unit-level guarantees; they do not prove that model transcripts, provider requests, gateway logs or all execution paths are free of plaintext.
