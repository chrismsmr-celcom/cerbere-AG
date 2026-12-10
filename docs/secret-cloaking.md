# Secret Cloaking — threat model and data-flow contract

**Status:** opt-in MCP gateway capability with explicit environment-variable and sandbox-isolated file sources; limited coverage, not universal or production-certified Secret Cloaking. See [file-backed source requirements](secret-cloaking-file-sources.md).

## 1. Objective

Secret Cloaking is intended to keep reusable credentials out of an agent's model context while still allowing an explicitly authorized tool operation to use them.

The target invariant is:

> An agent may request an operation that needs a secret, but it must not receive the secret value merely to make that operation possible.

Cerbere should replace registered secret values with opaque references at trusted boundaries, then resolve those references only inside a trusted execution boundary immediately before the authorized tool call. The secret must not be returned to the model, copied into ordinary event payloads, or written to logs.

This is stronger than redacting telemetry after a tool has already returned a secret to the agent.

## 2. Current primitives and the gap

The repository already contains related building blocks:

| Existing component | What it currently does | What it does not establish |
|---|---|---|
| `agentguard/taint.py` | Tracks sensitive values through guarded tool flows and blocks selected unsafe sinks, including encoded and fragmented values. | It does not prevent a raw secret from entering model context in the first place. |
| `agentguard/masking.py` | Masks recognized secret/PII spans in telemetry payloads before collector transmission. | Telemetry masking is not source interception and does not remove a secret already returned to an agent. |
| `agentguard/vault.py` | Seals incident-capture values to a collector-held private key during an explicitly opened incident. | Incident capture is not a general-purpose runtime credential broker or a tool-call authorization mechanism. |

Secret Cloaking must compose with these primitives without conflating their guarantees. The current implementation remains useful defense in depth. An opt-in MCP stdio prototype now covers one explicitly configured environment-secret → MCP text result → opaque reference → exact tool argument path. It does not yet satisfy the full end-to-end guarantees described below.

## 3. Assets

- Raw credentials: API keys, passwords, access tokens, private keys, database URLs and other registered secrets.
- Secret references: opaque identifiers that may safely appear in an agent request but must not grant authority by themselves.
- Resolution grants: narrowly scoped permission to use one or more secret references for a specific operation.
- Agent and tenant identity: authenticated principal, organization, session and parent/child delegation context.
- Evidence: decisions, provenance, resolution metadata and failure records. Evidence must not contain raw secret values.

## 4. Threat actors and assumptions

Threat actors include a prompt-injected or compromised agent, malicious content returned by a tool, a malicious MCP server, a compromised downstream tool, a tenant attempting cross-tenant access, and an attacker who obtains ordinary audit/log/database access.

The model assumes that the secret source and the local Secret Broker / execution boundary are trusted for the operation. If the host, broker process, secret manager, or operating system is fully compromised, the attacker may be able to obtain plaintext while it is being used. Secret Cloaking reduces exposure; it is not a defense against a fully compromised host.

## 5. Trust boundaries

1. **Secret source → broker:** secrets enter from an operator-managed secret store, environment provider, mounted file, or explicitly registered source. The broker validates source identity and tenant ownership.
2. **Broker → model context:** the agent receives only an opaque reference and safe metadata. It never receives the raw value.
3. **Agent → policy engine:** the agent requests a tool operation. The request is untrusted, including any reference, tool name, arguments, destination and claimed identity.
4. **Policy engine → resolver:** the policy engine authorizes a narrowly scoped resolution grant. The resolver does not decide policy independently.
5. **Resolver → tool boundary:** the broker substitutes the secret as late as possible, inside the trusted execution boundary, immediately before the tool receives its arguments.
6. **Execution → evidence:** only reference IDs, policy/grant IDs, hashes, outcome and bounded metadata may be recorded. Plaintext is excluded.

## 6. Intended data flow

```text
Operator secret store
       |
       v
Trusted Secret Broker ---- register / classify / rotate / revoke
       |
       +---- opaque reference ----> Agent / model context
                                      |
                                      | tool request + reference
                                      v
                              Unified Policy Engine
                                      |
                           scoped, one-use grant?
                              /             \
                            deny            allow
                             |                |
                       no resolution         v
                                     Trusted Tool Boundary
                                     resolve just-in-time
                                     substitute in memory
                                             |
                                             v
                                         Tool call
                                             |
                              result sanitization / taint
                                             |
                                             v
                              Evidence without plaintext
```

The reference is an identifier, not a bearer credential. Possessing or guessing a reference must not authorize resolution.

## 7. Authorization contract

A resolution grant should be bound to all of the following:

- authenticated tenant, organization and agent identity;
- parent agent and delegated child identity when applicable;
- secret reference ID and secret version;
- exact tool or registered capability;
- permitted argument location(s), not an unrestricted string replacement;
- destination or audience where relevant;
- session / correlation ID;
- expiry and one-use nonce;
- authorization-attempt ID and reason.

The resolver must verify the grant and consume its nonce atomically. Replays, expired grants, mismatched arguments, wrong agents, wrong tenants, revoked references and unknown tools must be denied.

The model must not be able to widen a grant by changing tool arguments after approval. The grant must bind to a canonical representation or a stable digest of the authorized operation.

## 8. Secret lifecycle

1. **Register:** accept a secret through a trusted source. Do not ask the model to paste a credential into a prompt.
2. **Classify:** label the value as `SECRET`; record source and ownership without persisting plaintext in ordinary event storage.
3. **Reference:** issue a random, non-derivable opaque reference. Do not encode the value, a reversible form, or a weak hash in the reference.
4. **Use:** authorize a specific operation and resolve just-in-time at the tool boundary.
5. **Rotate:** create a new secret version and invalidate or retire the old version according to policy.
6. **Revoke:** deny new resolutions immediately; invalidate outstanding grants.
7. **Delete / expire:** remove broker mappings and encrypted material according to retention policy. Evidence may retain non-sensitive tombstone metadata.

Secret references must be tenant-scoped. Reference IDs must not be enumerable or treated as authorization.

## 9. Required security properties

- **No model exposure:** raw values do not enter prompts, conversation history, tool descriptions, model-visible errors or model-visible telemetry.
- **No log exposure:** logs, traces, audit events, crash reports and metrics contain no raw values.
- **Late resolution:** substitution occurs as close as possible to the actual tool invocation.
- **Least authority:** grants are limited by identity, tool, argument location, destination, version, session, expiry and use count.
- **Fail closed:** missing broker, invalid grant, ambiguous placeholder, stale version, timeout or failed policy evaluation means no tool call. Never fall back to sending the placeholder as a raw credential or exposing the stored value to the agent.
- **Tenant isolation:** cross-tenant reference lookup and resolution are denied without revealing whether another tenant's reference exists.
- **Replay resistance:** grants are bound to the exact operation and consumed atomically.
- **Safe result handling:** tool results are scanned and taint-tracked; a tool must not echo a resolved credential back into the agent context.
- **Bounded evidence:** record that a reference was used, by whom, under which policy and for which tool. Do not record the secret or its reversible representation.

## 10. Threats and mitigations

| Threat | Required mitigation |
|---|---|
| Prompt injection asks the agent to print or transmit a credential | Agent only has a reference; policy denies unauthorized resolution and outbound use. |
| Agent guesses or enumerates reference IDs | High-entropy references, tenant scoping, authenticated lookup and no existence oracle. |
| Agent changes arguments after approval | Canonical operation binding and atomic one-use grant consumption. |
| Tool echoes the credential in its output | Result inspection, taint propagation and output redaction before the result reaches the model. |
| Secret appears in exception text or debug logs | Structured errors with secret-free messages; log-scrubbing tests over success and failure paths. |
| Partial, encoded or fragmented exfiltration | Existing taint/shingle/encoding controls remain active; Secret Cloaking must not replace them. |
| Subagent receives a parent's reference | No implicit inheritance. Require explicit delegated scope, recipient identity and expiry. |
| Cross-tenant reference replay | Tenant/org binding checked by the broker and policy engine on every resolution. |
| Broker or collector unavailable | Fail closed for operations requiring resolution; preserve the opaque reference and emit bounded diagnostics. |
| Host is fully compromised | Explicit residual risk; use OS isolation, secret-manager controls and host hardening. |

## 11. Explicit non-goals and limitations

- This does not protect secrets that have already been copied into model context before registration or interception.
- This does not make an agent with unrestricted shell access safe. If it can read the source file or environment variable directly, it can bypass a broker-only path; source access must be mediated or isolated.
- This does not guarantee protection against a compromised host, broker, secret manager or authorized downstream process.
- A placeholder alone is not a security boundary. It is safe only when every resolution path is authenticated, authorized, scoped and audited.
- IncidentVault remains a separate, opt-in forensic capture path. Its ability to seal a value must not be interpreted as permission to resolve a Secret Cloaking reference.

## 12. Implementation sequence

1. Define a versioned secret-reference and resolution-grant contract.
2. Implement a local broker interface with an in-memory test backend and a production secret-store adapter boundary.
3. Add authenticated, tenant-scoped register / resolve / rotate / revoke operations.
4. Add policy-engine authorization and atomic one-use grants bound to canonical tool arguments.
5. Integrate late substitution into SDK, MCP gateway and native hook execution paths.
6. Add result-side taint/redaction and secret-free structured error handling.
7. Add cross-tenant, replay, expiry, revocation, malformed placeholder, log-leak and failure-injection tests.
8. Add operator documentation for source registration, rotation, revocation, deployment boundaries and incident response.

Do not advertise Secret Cloaking as shipped until the end-to-end integration tests prove that a registered raw secret never reaches the model context and cannot be resolved outside an authorized tool operation.

## 13. Acceptance criteria for this design phase

- Threat actors, assets and trust boundaries are explicit.
- Current masking, taint and incident-vault guarantees are separated from the proposed cloak.
- The resolution contract defines identity, scope, destination, argument binding, expiry, replay and revocation.
- Failure behavior is fail-closed and does not leak values through logs or errors.
- Residual risks and non-goals are explicit.
- The implementation sequence and end-to-end proof requirements are testable.


## 14. Current opt-in MCP gateway implementation

The current implementation is opt-in through `secret_bindings` in the multi-upstream gateway configuration and requires `AGENTGUARD_ENFORCEMENT_MODE=enforce`; observe mode is rejected because it cannot guarantee that policy denials prevent secret resolution.

It registers explicit environment-variable bindings and OCI-sandbox-isolated file bindings in an encrypted SQLite store. Bound environment variables and gateway key material are removed from upstream subprocess environments. File bindings require an OCI sandbox and a source file outside its mounted workspace; the source file is not mounted into the upstream container. Matching values in plain MCP text results, embedded text resources and textual base64 resource blobs are replaced with random opaque references. A reference resolves only when it occupies the exact configured tool argument path. Resolution happens only after the normal tool-call authorization succeeds and is bound to that authorization-attempt ID through a short-lived Ed25519-signed grant. The grant binds identity, reference version, exact tool and argument path, canonical operation digest, audience, expiry and one-use nonce. Grant consumption and the reference use counter are atomic in SQLite. Registered plaintext arguments are rejected before policy evaluation or telemetry. A denied or failed resolution blocks forwarding; only one reference is currently allowed per tool call to avoid partial multi-reference consumption.

The older `agentguard.secret_registry.SecretRegistry` remains a process-local test/prototype primitive; it is not the storage backend used by the current multi-upstream gateway.

Example configuration:

```bash
export AGENTGUARD_TENANT_ID="tenant-a"
export AGENTGUARD_ORG_ID="org-a"
export AGENTGUARD_AGENT_ID="database-agent"
export DATABASE_PASSWORD="synthetic-test-secret"
export AGENTGUARD_MCP_SECRET_BINDINGS='[{"env":"DATABASE_PASSWORD","tool":"query","argument_path":"credentials.password","ttl_seconds":300,"max_uses":1}]'
```

The `tool` value is the upstream MCP tool name, without the gateway namespace.
The binding is exact: a reference in another tool or argument path is rejected.
The upstream process receives the value only in the resolved argument; the
registered source variable is removed from its inherited environment.

**Current limitations:**

- One environment variable maps to one upstream tool and one exact argument path
  per gateway process.
- Secret values are encrypted at rest in SQLite with AES-256-GCM; AES and Ed25519 private keys remain external to the database. Stable binding identity preserves references and use quotas across gateway restarts when the same protected database and keys are reused.
- Signed grants are short-lived, audience-bound and consumed once; revocation and use limits are enforced by the store. Operator key rotation, KMS integration, retention cleanup and multi-replica coordination beyond a shared SQLite file remain open.
- Plain text blocks, embedded text resources and textual base64 resource blobs are cloaked. Images, audio, binary resources and unknown extension blocks are not transformed; the default response inspector blocks opaque content.
- Direct shell/filesystem/provider calls and paths bypassing this gateway are not covered.
- The gateway host process and its environment remain trusted. A downstream
  tool that receives a secret can still misuse it.
- The prototype does not prove universal absence of plaintext from every model
  transcript, provider request, log or crash report.

Use synthetic credentials for validation. Do not deploy production secrets or
describe this as a generally shipped Secret Cloaking capability.


## 15. File-backed sources

A binding may use exactly one source field:

- `env`: read a named gateway environment variable (existing behavior).
- `file`: read an absolute host file path (new behavior).

File-backed bindings are rejected unless the upstream has an OCI sandbox. The source file must be outside the sandbox's mounted workspace, must be a regular non-empty UTF-8 file no larger than 64 KiB, and must not be group/other accessible on POSIX. Symlinks at the final path component are rejected on systems that support `O_NOFOLLOW`. Windows ACLs are not inspected.

See [the complete file-source guide](secret-cloaking-file-sources.md) for configuration, permissions, rotation and platform-specific requirements. File registration happens at gateway startup; replacing the source file requires a controlled gateway restart and secret-reference lifecycle handling. This does not intercept direct filesystem, shell or provider access outside the configured gateway and sandbox.
