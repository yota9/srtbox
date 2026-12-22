# srt-broker

One process per Hermes chat. It holds srt's `SandboxManager`, wraps commands and decides where they may connect.

```bash
node src/main.mjs --socket <0700 folder>/s [--idle-minutes 30] [--ask-timeout-s 90]
```

It prints `ready` to stdout once the socket is listening. It lives as long as its stdin is open: the parent holds
that pipe, so if the parent dies, the broker exits. The proxy goes with it, and the network of running commands
closes.

## Protocol

A unix socket, one JSON object per line, one client. A request `{id, op, …}` gets `{id, ok, …}` or
`{id, ok:false, error}`. Requests run in order.

| op | Fields | Reply |
|---|---|---|
| `wrap` | `cmd_id`, `command`, `shell?`, `fs` | `wrapped`: a string for `bash -c` |
| `set_net` | `mode`, `allow?`, `deny?` | `mode` |
| `ask_reply` | `ask_id`, `allow`, `reason?`, `ttl?` (s) | `known`: the question was still open |
| `status` | | mode, lists, number of open questions |
| `shutdown` | | |

`fs`: `allowRead`, `allowWrite`, `denyRead`, `denyWrite`, `scratch`, each a list of absolute paths.

| Event | Fields |
|---|---|
| `hello` | `protocol`, `pid` |
| `ask` | `ask_id`, `host`, `port` |
| `ask_closed` | `ask_id`, `why`: `timeout`, `policy`, `closed`; the dialog can be removed |
| `connected` | `host`, `port`: a command connected to a site. Home-network devices allowed by address are not reported |
| `violation` | `cmd_id` (or `null`), `line` |
| `bye` | `why` |

## Rules

- The network is off until the first `set_net`. An invalid `set_net` keeps the previous mode.
- Only `allow: true` allows. Silence, a dropped connection and any other answer mean no.
- Repeated connections to one `host:port` wait for one question. `ttl` remembers the answer; a refusal is
  remembered for 30 s.
- This computer (`127.0.0.1`, `127.1`, `localhost`, its own IPs) is closed in every mode and cannot be allowed.
- The local network (`10.*`, `192.168.*` and so on) is closed in `all` and `blacklist`; `manual` asks, and
  `whitelist` needs an explicit allow.
- The home folder is hidden except for what was granted. The home folder itself and anything above it cannot be
  granted.
- In writable folders `.git/hooks`, `.git/config`, `.zshrc`, `.mcp.json` and other names from `src/fspolicy.mjs` are
  protected. `scratch` does not have them, so that `git clone` works there.

## Limitations

- `wrap` accepts `local_ports`: srt's rule for the proxy port is repeated for each of them. If srt changes the shape
  of that rule, the command will not start.
- The agent can put a new "repository" with dangerous settings in its folder (a bare one, or one moved in from the temporary
  folder). Existing ones cannot be replaced: the plugin names them in `fs.repos`. Do not run `git` in unfamiliar subfolders the agent created.
- `git init`, `git clone`, `git worktree add` and `git remote add` do not work inside a writable folder: they write to `.git`. Commits
  work.
- A new network mode applies from the next connection; an open one is not cut.
- A running command's file rights do not change.
- Commands can read files outside the home folder, `/Volumes` included. Close them with `denyRead`.
- Idle time is counted by client messages. If a background process runs in the chat, the plugin must send `status`
  now and then, or the broker exits and closes the process's network.

## `srt-mcp`: an MCP server in a sandbox

```bash
bin/srt-mcp --read /some/folder --write /some/cache --site example.com -- program argument
```

A separate program, not tied to a chat's broker: each MCP server gets its own process and the rights given on its
command line. It does not change the server's input or output. It keeps every `.git` in place, but does not look for
repositories: a server with `--write` on a folder above them could replace a whole one. Without `--site` the network is closed; it asks no
questions. It has its own temporary folder, removed on exit.

## Tests

```bash
npm test
```

Run from the repository root. They need macOS and internet access (they reach `github.com` and `pypi.org`) and
take about a minute.
