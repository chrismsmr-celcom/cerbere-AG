# Persistent Secret Cloaking and Signed MCP Grants

**Status:** encrypted storage and signed one-use grants are integrated into the collector's stdio MCP gateway. The integration is opt-in and requires explicit operator configuration.

## What the gateway does

When `AGENTGUARD_MCP_SECRET_BINDINGS` is configured:

1. The gateway reads each explicitly bound secret from its named environment variable.
2. It stores the value in SQLite using AES-256-GCM. The database contains ciphertext and scope metadata, not plaintext.
3. The model-facing MCP argument uses an opaque reference. Registered plaintext values are rejected if an agent sends them directly.
4. The source secret variables and key material are removed from the environment inherited by the upstream MCP process.
5. The shared Decision Bridge authorizes the exact tool call first. Only after it returns successfully does the gateway issue an Ed25519-signed grant.
6. The grant binds the reference/version, tenant, organization, agent, session, exact tool, argument path, canonical request digest, authorization-attempt ID, audience, expiry and nonce.
7. The resolver atomically consumes the grant nonce and the stored reference's use allowance in SQLite before decrypting. Replaying a grant or exceeding `max_uses` fails closed.
8. Text results and upstream error strings are cloaked before returning to the agent.

The current gateway permits one secret reference per tool call and exact argument-leaf replacement only.

## Configuration

Install the signing extra:

```bash
pip install "cerbere-ag[signing]"
```

Configure these environment variables in the gateway process:

| Variable | Required | Purpose |
|---|---:|---|
| `AGENTGUARD_MCP_SECRET_BINDINGS` | Yes, to enable | JSON array mapping environment variables to exact upstream tools and argument paths |
| `AGENTGUARD_TENANT_ID` | Yes | Trusted tenant scope |
| `AGENTGUARD_ORG_ID` | Yes | Trusted organization scope |
| `AGENTGUARD_AGENT_ID` | Yes | Trusted agent scope |
| `AGENTGUARD_SECRET_STORE_PATH` | Yes | SQLite database path on a protected persistent volume |
| `AGENTGUARD_SECRET_STORE_KEY_B64` | Yes | Base64-encoded 32-byte AES-256 key |
| `AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64` | Yes | Base64-encoded 32-byte Ed25519 private key |
| `AGENTGUARD_SECRET_GRANT_AUDIENCE` | No | Grant audience; defaults to `mcp-gateway:<server-label>` |
| `AGENTGUARD_ENFORCEMENT_MODE` | Yes | Must be `enforce`; observe mode is rejected |

Generate independent keys locally and store them in a secret manager or protected runtime mount. Never commit them or pass them to the upstream process:

```python
import base64
import secrets
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

aes_key = secrets.token_bytes(32)
signing_key = Ed25519PrivateKey.generate().private_bytes(
    serialization.Encoding.Raw,
    serialization.PrivateFormat.Raw,
    serialization.NoEncryption(),
)
print("AGENTGUARD_SECRET_STORE_KEY_B64=" + base64.b64encode(aes_key).decode())
print(
    "AGENTGUARD_SECRET_GRANT_PRIVATE_KEY_B64=" + base64.b64encode(signing_key).decode()
)
```

Example binding:

```json
[
  {
    "env": "DATABASE_PASSWORD",
    "tool": "query",
    "argument_path": "credentials.password",
    "ttl_seconds": 300,
    "max_uses": 1
  }
]
```

The tool name is the upstream tool name without the server label. The gateway binds it internally to `mcp:<server-label>:<tool>`. Argument paths are exact and case-sensitive.

## Storage and operational guarantees

- AES-256-GCM protects secret values at rest. Associated data binds ciphertext to the reference, tenant, organization and secret version.
- The AES key and Ed25519 private key are external to SQLite. The resolver verifies grants using the derived public key.
- SQLite schema v2 persists `max_uses` and the use counter for each stored reference. Existing schema v1 databases are migrated with a safe default of one use per reference.
- Grant nonce consumption and use-counter updates occur in a `BEGIN IMMEDIATE` transaction. This protects concurrent use against a single shared SQLite database.
- The database file is restricted to owner permissions where POSIX permissions are supported. Protect the SQLite WAL file, backups and persistent volume to the same standard.
- The upstream process does not inherit the source secret environment variables or the AES/signing key variables.

## Boundaries still open

- This integration currently covers the collector's stdio MCP gateway only. Other MCP transports, SDK integrations, shell/filesystem paths and direct provider calls are not covered by this adapter.
- Only one opaque reference per tool call is supported. The reference must occupy the complete value at one configured argument path.
- Output cloaking covers MCP text blocks and error strings. It does not yet transform images, embedded binary data or arbitrary structured content.
- SQLite replay/use accounting is local to one shared database file; independent database replicas do not coordinate.
- The gateway currently creates a fresh reference when it registers each environment binding at process startup. The use counter is durable for an existing reference, but `max_uses` is not yet continuous across gateway restarts because the new startup reference starts with a fresh counter. Stable binding identity and safe reference reuse/rotation are follow-up work.
- Key rotation, multi-key migration, KMS integration, retention cleanup, backup encryption and secret-version rotation are not implemented.
- The process necessarily holds plaintext in memory while resolving and forwarding the authorized call. A compromised host or process can expose it.
- This is not an end-to-end proof that all logs, transcripts, provider requests and alternate execution paths are free of plaintext. Run the full leakage test suite before production use.

## Validation

Store-level unit tests cover encrypted-at-rest persistence and recovery of an existing reference after reopening the database, wrong-key and ciphertext-tamper failures, schema migration, grant signature/scope/digest checks, expiry, revocation, replay, concurrent replay and persistent per-reference use limits. Gateway-level tests verify configuration, upstream environment scrubbing, pre-authorization plaintext rejection and post-authorization resolution. Gateway-level quota continuity across process restarts is not yet implemented. Gateway-level tests verify configuration, upstream environment scrubbing, pre-authorization plaintext rejection and post-authorization resolution.