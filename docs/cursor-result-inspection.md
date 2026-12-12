# Cursor post-tool result inspection

Cerbere's Cursor adapter now normalizes the following post-execution events: postToolUse, postToolUseFailure, afterShellExecution, and afterMCPExecution.

- postToolUse is inspected before the result is returned to the model. High-confidence injection patterns cause the adapter to return a withheld result through updated_mcp_tool_output. Supported secret patterns are redacted.
- postToolUseFailure records a failure event; it has no successful result to inspect.
- afterShellExecution and afterMCPExecution are telemetry/inspection inputs only. They are not treated as a result-replacement control point.
- The MCP server name is recorded only when the host includes it in the event payload. Cerbere does not guess it from a tool name.

Cursor's hook surface has a known asymmetry: afterMCPExecution receives server context but its return value is not used to replace the result; postToolUse can replace the result but may omit server identity. See the upstream discussion: https://github.com/cursor/cookbook/issues/50.

Configure the adapter with postToolUse in .cursor/hooks.json in addition to the pre-execution hooks. Use the same fail-closed wrapper used by the other native hooks. Result inspection is defense in depth and does not undo an already completed tool execution; it prevents unsafe output from being reintroduced into the agent context.
