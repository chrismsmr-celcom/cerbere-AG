# Multi-agent authority, lineage and access control

## Delegation model

Delegation is tenant- and organization-scoped and stored in the collector database. Every worker reads the same records. A grant binds a parent agent, child agent, scope set, expiry and optional parent delegation.

A child grant is accepted only when:
- the parent grant is active and belongs to the same tenant and organization;
- the parent grant's child is the agent requesting to delegate;
- every child scope is contained by the parent scope set;
- the child expiry does not exceed the parent expiry;
- the grant does not delegate to itself.

Use tools.* for all tool scopes or narrow grants such as tools.read, tools.write, tools.shell, or tools.mcp:server:tool. A parent must also receive the explicit delegations:delegate scope before it can create descendant grants; this scope must be present throughout the ancestor chain. A child grant does not inherit delegations:delegate unless it is explicitly included in the attenuated child scope set. Scope matching is case-sensitive except that native adapters normalize tool names to lowercase. Avoid broad grants unless the child actually needs them.

## Runtime enforcement

Configure a delegated child with:
- AGENTGUARD_API_KEY: that child's own registered agent API key;
- AGENTGUARD_AGENT_ID: the matching registered child agent ID;
- AGENTGUARD_PARENT_AGENT_ID: the immediate parent agent ID;
- AGENTGUARD_DELEGATION_ID: the grant ID created by the control plane;
- AGENTGUARD_COLLECTOR_URL: collector base URL;
- AGENTGUARD_DELEGATION_ENFORCEMENT=true: enable online delegation checks for every authenticated SDK tool call.

When `AGENTGUARD_DELEGATION_ENFORCEMENT=true`, the core SDK synchronously asks the collector to verify the authenticated agent before every tool execution. This setting must be controlled by the runtime operator, not by agent-authored configuration. Root agents are allowed only when the server has no delegated-only binding for that identity. A child must present its parent ID and grant ID; the collector verifies tenant, organization, authenticated child identity, parent, grant, expiry, ancestor chain and `tools.<normalized-tool-name>` scope. The delegated-only requirement is bound to the registered agent identity in the database, so removing the child-specific parent/grant variables does not bypass the check while global enforcement remains enabled. An unavailable authorization endpoint fails closed whenever delegation enforcement is enabled. For backward compatibility, SDK delegation checks are opt-in unless a parent or grant ID is explicitly configured.

An authorized human administrator/developer can create a root grant. A delegated child agent can create a descendant grant through POST /api/security/delegations using its own API key, its own agent ID as parent_agent_id, and its parent_delegation_id. The registry enforces scope and expiry attenuation. A child can revoke only its own child-delegation subtree; a human with delegations:manage can revoke any grant in the tenant.

## Revocation

Revoking a grant marks the grant and all currently known descendants revoked in one database transaction. Runtime authorization also checks every ancestor on every request. Therefore, even if a descendant record is stale or a worker has cached an earlier grant, a revoked ancestor makes the whole chain invalid. The child identity remains delegated-only after revocation, so it cannot silently fall back to root authority. A human with delegations:manage can explicitly promote it back to independent-root mode after all incoming grants are expired or revoked; this promotion is audited.

## Lineage

Native post-tool and lifecycle events send value-free lineage metadata to POST /api/security/lineage. The collector derives tenant, organization and agent identity from the authenticated API key; payload identity fields cannot override it. Parent-linked events require the live delegation and matching tool scope.

The SDK automatically derives opaque data IDs from long string leaves in masked tool inputs and outputs, then links result records to input IDs with parent_data_ids. The collector validates that referenced parent data IDs already exist in the same agent or verified delegation ancestry; arbitrary cross-tenant, sibling-agent or fabricated parent references are rejected. Raw values are never written to provenance records. Short values are skipped. By default IDs use SHA-256; set AGENTGUARD_LINEAGE_HMAC_KEY to a shared secret across participating agents to make identifiers resistant to offline guessing. Do not put prompts, tool arguments, file contents, secrets, or result payloads directly in custom lineage metadata. A trace ID, parent, child, event kind, tool name, delegation ID and opaque data IDs are enough to reconstruct the relationship without duplicating sensitive content.

The dashboard's Authority view lists active grants, cascade revocation, lineage events and RBAC overrides. The lineage view is event-based; it does not claim semantic data-flow reconstruction when upstream adapters do not supply stable data IDs.

## Human RBAC overrides

Tenant admins can set explicit per-user allow or deny overrides for the collector's permission catalog. An explicit deny wins over the role matrix; an explicit allow grants only that named permission. Overrides are scoped to the user's tenant and organization and are written to the identity audit log. If the override store is unavailable, permission checks fail closed and deny the request rather than silently bypassing the lookup.

## Cursor result inspection

Cursor's postToolUse hook is the result-replacement boundary for MCP results: Cerbere inspects tool_output and withholds high-confidence prompt-injection results or redacts supported secret patterns when the event is identifiable as an MCP result. It does not claim that non-MCP shell/file outputs can be rewritten through this field. afterMCPExecution is captured for telemetry only because Cursor does not currently honor a replacement response from that hook. Cursor's postToolUse payload may omit MCP server identity; in that case the adapter records only the tool identity it actually received and does not infer a server.

This is a deterministic inspection layer, not a claim that all possible prompt injections or secrets are detected. Host event coverage and result replacement behavior should be validated against the installed Cursor version.

## Adaptive judge routing

The LLM cascade now orders configured providers using observed latency and
failure rate. Metrics are shared through the configured judge Redis cache when
available; without Redis, adaptation is process-local. Ambiguous/uncertain
responses escalate to another configured provider. A final ambiguous result
remains a review outcome; provider failure remains unavailable and must be
handled fail-secure by the caller.

Set AGENTGUARD_JUDGE_ROUTING=static to preserve the configured provider order.
The default is adaptive. Provider model pinning and secret scrubbing remain in
place. This router optimizes provider selection; it does not treat a model
verdict as an authorization authority.

## Native post-result coverage

Claude Code PostToolUse results are inspected and can be withheld or returned
with supported secret patterns redacted. Codex PostToolUse results are
inspected; unsafe or secret-bearing results are replaced with a blocking
feedback response. Cursor result replacement is limited to MCP results that
the adapter can identify as MCP-capable. Other Cursor post-result events are
observed, but the current host protocol does not provide a general result
replacement contract for every tool type.
