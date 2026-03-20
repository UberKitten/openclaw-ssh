# openclaw-ssh

An [OpenClaw](https://openclaw.ai) extension that provides native SSH tool calls with connection pooling, shell wrapping, and background session support.

## Why?

LLM agents need to run commands on remote machines. The typical approach — `exec("ssh host 'command'")` — has problems:

- **Shell escaping hell.** Commands pass through the local shell, SSH, then the remote shell. Quotes, pipes, and special characters get mangled at each layer.
- **No connection reuse.** Every command opens a new TCP connection + SSH handshake. Adds 200-400ms per command.
- **No background support.** Long-running commands block the agent until they complete or timeout.
- **Too many keys.** If your SSH agent has many keys, you hit `MaxAuthTries` failures before the right key is offered.

openclaw-ssh solves all of these.

## Features

- **Connection pooling** — Connections are reused across commands (5-min idle timeout, max 10 pooled). Repeat commands to the same host take ~50ms.
- **PowerShell EncodedCommand** — `shell: "powershell"` encodes the command as UTF-16LE base64, bypassing all escaping issues. Adds `-NonInteractive -NoProfile` by default.
- **Shell wrapping** — Also supports `cmd`, `bash`, and `sh` wrappers for explicit shell selection.
- **Background sessions** — Long-running commands can auto-background after `yieldMs` milliseconds, or start backgrounded immediately with `background: true`. Check progress with `ssh_status`.
- **IdentitiesOnly filtering** — When your SSH config specifies `IdentitiesOnly yes` with an `IdentityFile`, the extension creates a filtered agent that only offers the matching key. No more `Too many authentication failures`.
- **SSH config integration** — Reads `~/.ssh/config` with auto-reload on file changes. Supports host aliases, user overrides, port mappings, and identity files.

## Tools

### `ssh`

Execute a command on a remote host.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `host` | string | ✓ | SSH config host alias or `user@hostname` |
| `command` | string \| string[] | ✓ | Command to run. Array form preserves spaces in arguments. |
| `timeout` | number | ✓ | Hard kill timeout in seconds |
| `shell` | string | | `powershell`, `cmd`, `bash`, or `sh` |
| `workdir` | string | | Remote working directory |
| `user` | string | | Override SSH config user |
| `background` | boolean | | Return immediately with session ID |
| `yieldMs` | number | | Auto-background after this many ms (default: 10000) |
| `profile` | boolean | | Load PowerShell profile (default: false) |

### `ssh_status`

Check the status of a backgrounded SSH command.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `sessionId` | string | ✓ | Session ID from a backgrounded `ssh` call |

### `ssh_kill`

Kill a backgrounded SSH session.

| Parameter | Type | Required | Description |
|-----------|------|----------|-------------|
| `sessionId` | string | ✓ | Session ID to kill |

### `ssh_sessions`

List all active backgrounded SSH sessions. No parameters.

## Installation

Copy or clone this extension into your OpenClaw extensions directory:

```bash
cd ~/.openclaw/extensions
git clone https://github.com/UberKitten/openclaw-ssh.git
cd openclaw-ssh
npm install
```

Then add it to your `openclaw.json`:

```json
{
  "extensions": {
    "load": ["openclaw-ssh"],
    "openclaw-ssh": {
      "enabled": true
    }
  }
}
```

Restart your OpenClaw gateway to load the extension.

## SSH Config

The extension reads your `~/.ssh/config` and auto-reloads when the file changes. Recommended pattern for agent-based key management:

```
Host myserver
    HostName 192.168.1.100
    User deploy
    IdentityFile ~/.ssh/myserver_ed25519.pub
    IdentitiesOnly yes
```

With `IdentitiesOnly yes`, only the key matching the `.pub` file will be offered from your SSH agent — no private keys need to touch disk.

## License

MIT
