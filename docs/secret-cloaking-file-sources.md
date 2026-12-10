# File-backed Secret Cloaking sources

**Status:** opt-in capability in the multi-upstream MCP gateway. File sources require an OCI-sandboxed upstream. This is not host-wide file interception and does not protect paths that bypass the gateway.

## Why the sandbox is mandatory

A normal local subprocess can often read any file that the gateway's OS user can read. Replacing a file value in the gateway does not help if the upstream process can open the original file itself.

For that reason, a file-backed binding is rejected unless its upstream has an OCI sandbox configured. The secret file must also be outside the configured host workspace: the sandbox launcher mounts only that workspace and does not mount the source file. Do not add the secret directory to the workspace or to any other upstream mount.

This isolation depends on the OCI runtime, host kernel and daemon remaining trusted. Prefer rootless Docker or Podman. The gateway host process itself can read the source file.

## Configuration

Use exactly one source field per binding: `env` or `file`. The existing environment-variable form remains supported.

```json
{
  "servers": [
    {
      "label": "database",
      "command": ["python", "/opt/mcp/database_server.py"],
      "allowed_tools": ["query"],
      "sandbox": {
        "runtime": "docker",
        "image": "registry.example/database-mcp@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "workspace": "/srv/agent-workspace",
        "mount_path": "/workspace",
        "workspace_read_only": true,
        "network": "none"
      },
      "secret_bindings": [
        {
          "file": "/etc/cerbere/secrets/database-password",
          "tool": "query",
          "argument_path": "credentials.password",
          "ttl_seconds": 300,
          "max_uses": 1
        }
      ]
    }
  ]
}
```

The file path is resolved on the gateway host. The value is registered in the encrypted Secret Store using the same identity, upstream, tool and argument-path scope as environment-backed values. The source path is metadata; plaintext is not written to the gateway configuration or SQLite metadata.

## File handling rules

- The path must be absolute and resolve to a regular file.
- Symlinks are rejected where the operating system supports `O_NOFOLLOW`.
- The file is read through an open file descriptor and checked with `fstat`.
- The maximum accepted size is 64 KiB.
- The content must be UTF-8 and non-empty.
- One final line ending (LF or CRLF) is removed, which supports common mounted-secret file conventions.
- On POSIX, group-readable, group-writable, world-readable or world-writable files are rejected; use mode `0600` or stricter.
- Windows ACLs are not inspected by this implementation. Administrators must restrict the file ACL to the gateway service identity and trusted administrators.
- The source file is read at gateway startup. Replacing the file does not rotate the stored secret in a running gateway. After a controlled source-file change and gateway restart, the stable binding detects the changed value, revokes the previous stored reference and registers a new one; references issued before rotation must no longer resolve.

The upstream receives the plaintext only in the exact authorized tool argument after policy allows the operation. The gateway does not pass the source file path or file contents through the upstream environment.

## Example source-file preparation

Linux/macOS:

```bash
sudo install -d -m 0700 /etc/cerbere/secrets
sudo install -m 0600 /dev/null /etc/cerbere/secrets/database-password
sudo sh -c 'printf %s "$DATABASE_PASSWORD" > /etc/cerbere/secrets/database-password'
```

On Windows, place the file in a directory not mounted into the sandbox workspace and grant read access only to the Windows identity running the gateway plus required administrators. Do not put the secret in the repository, workspace, Docker build context, or a source-controlled config file.

## Explicit limitations

This feature does not intercept arbitrary filesystem reads, shell commands, editor access, browser downloads, or provider SDK calls. It does not stop a compromised gateway host or OCI runtime from reading the file. It protects only operations routed through the configured gateway and the configured sandbox boundary. Use synthetic values for validation before considering real credentials.
