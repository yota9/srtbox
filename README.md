# srtbox

**Per-chat sandboxing for the [Hermes](https://github.com/NousResearch/hermes-agent) agent on macOS, built on Anthropic's
[`sandbox-runtime`](https://github.com/anthropics/sandbox-runtime) (srt).**

Every terminal command, background process, `execute_code` run and file tool call of a Hermes chat runs inside a macOS
Seatbelt sandbox. Your home folder is hidden, only the folders you grant are visible, and a new website stays closed
until you allow it. Rights belong to each chat, and only a human can grant or revoke them: from the **Rights** pane
in Hermes Desktop or with the `/sandbox` command.

> [!WARNING]
> **This project is entirely vibe-coded.** An AI coding agent wrote all of its code, tests and documentation under
> my direction. No security professional has audited it. It is provided **as is, without warranty of any kind**,
> and I take **no responsibility** for anything it does or fails to do: data loss, leaked secrets, a sandbox escape
> or anything else. It is one layer of defense, not a guarantee. Read the code, run the tests and decide for yourself
> before you trust it with anything that matters.

<p align="center">
  <img src="images/panel.png#gh-light-mode-only" width="636" alt="The Rights pane in Hermes Desktop, shown in two columns">
  <img src="images/panel-dark.png#gh-dark-mode-only" width="636" alt="The Rights pane in Hermes Desktop, shown in two columns">
</p>

## Features

- **Sandboxed terminal backend.** `terminal.backend: srtbox` runs `terminal`, background processes, `execute_code`
  and the file tools in srt. If the sandbox cannot start, the command does not run: there is no fallback to the host.
- **Rights per chat.** Each chat has its own folders (read or write), network mode, site lists, terminal mode and
  MCP server modes. Settings give the defaults; a chat can widen or narrow them.
- **Network on request.** In the default *Ask per site* mode Hermes asks you about each new site, and the command
  waits for the answer. There are also *Off*, *Allowed sites only*, *All but blocked* and *All sites*.
- **Questions in a window.** A closed site, local port, home-network device or folder brings up a dialog:
  *Deny*, *For 10 minutes*, *This chat* or *All chats*. No answer within a minute means no (`ask_seconds`); a chat
  can wait as long as it takes instead (*Wait for my answer* in the pane, `/sandbox wait on`).
- **Prompt-injection guard.** Once a chat reads text from the web, search results included, the plugin marks it. From then on terminal
  commands, cron jobs, skill changes and memory writes need confirmation. Files that other tools read as
  instructions or run on their own (`AGENTS.md`, `.github/workflows`, `.envrc`, …) are closed for writing.
- **Tools outside the sandbox are gated.** Browser control, `computer_use`, page previews and MCP servers run on
  the host. Each has an *On / Ask / Off* switch per chat.
- **MCP servers in a sandbox.** `srt-mcp` starts an MCP server inside srt with its own folders and sites.
- **Visibility.** The pane lists what the chat ran (an arrow opens a long command in full), what it searched the web for and the links it got, which sites it
  reached, which files it opened and which files its commands made or changed (with a *Made and changed* filter), recent refusals and its running processes. You can
  stop a process with one click, and right-click a folder or file to show it in Finder. The lists survive a restart
  of Hermes.
- **Chat instructions.** Text you write for one chat ("answer briefly", "write the code in TypeScript") is added to
  every message you send in it.
- **Audit log.** Every refusal, question, answer and rights change is written to a JSON-lines file only you can read.
- **English and Russian** interface.


## How it works

```mermaid
flowchart LR
    subgraph Hermes["Hermes (host)"]
        A[Agent] -->|terminal, execute_code, file tools| P[srtbox plugin]
        D[Desktop: Rights pane, dialogs] <-->|RPC| P
    end
    P <-->|unix socket| B1[srt-broker: chat 1]
    P <-->|unix socket| B2[srt-broker: chat 2]
    B1 --> S1["sandbox-exec<br/>command"]
    S1 -->|all traffic| X1[srt proxy]
    X1 -->|allowed sites| Net((Internet))
    X1 -.->|new site| B1 -.->|question| D
```

- The **plugin** (Python, `srtbox/`) is a Hermes terminal backend plus hooks. It knows each chat's rights, decides
  which folders a command sees, gates tools that run outside the sandbox and asks you questions.
- The **broker** (Node, `broker/`) is a small process per chat that holds srt's `SandboxManager`. srt is a Node
  library, so the Python plugin talks to it through the broker over a private unix socket. The broker wraps each
  command in a Seatbelt profile and runs srt's network proxy. Each chat has its own proxy, so a site you open for one
  chat stays closed in the others.
- Every command's traffic goes through the proxy. The broker checks each connection against the chat's network
  mode and lists, and forwards a question to you when the mode says to ask.
- Commands cannot see the broker's socket, `~/.hermes` or the plugin's own code. The environment is built from an
  allow list, so API keys and gateway tokens do not reach commands.

Protocol details: [broker/README.md](broker/README.md).

## Status

Working and in daily use on Hermes 1.0.7, macOS. The manifest asks for Hermes 1.0.3 or newer.

| Area | State |
|---|---|
| Terminal, background processes, `execute_code`, file tools in srt | Works |
| Rights pane, chat marks, question dialogs in Hermes Desktop | Works |
| Chat instructions, *Show in Finder*, files made by commands | Works |
| `/sandbox` command (Desktop, TUI, CLI, messengers) | Works |
| Chats in Telegram and other messengers | Work, but a question about a new site, port or folder is refused at once: its dialog exists only in Hermes Desktop. Open access with `/sandbox` in that chat, or in the Rights pane |
| `/bg` and `/btw` tasks | Start with strict rights: Hermes does not tell plugins which chat started them |
| Linux, Windows | Not supported yet. srt runs there too; the plugin's port handling, refusal messages and process tracking are written for macOS for now |

The plugin depends on the exact shape of a few Hermes internals. After you update Hermes, run the tests.

## Requirements

- macOS (uses `sandbox-exec`, which ships with macOS)
- Hermes 1.0.3 or newer (tested on 1.0.7)
- Node 22.12 or newer. The plugin also finds the Node that Hermes installs in `~/.hermes/tools`.

## Installation

### With Hermes

```bash
hermes plugins install yota9/srtbox --enable --force
```

When Hermes asks whether to install the Node dependencies, answer yes. The only dependency is srt itself
(`@anthropic-ai/sandbox-runtime` 0.0.83, pinned in `package-lock.json`), installed into the plugin's own
`node_modules`. Hermes asks this only in a terminal. If you said no, or installed from a script, run `./install.sh`
in the plugin folder (`~/.hermes/plugins/srtbox`).

**Why `--force`.** Hermes scans plugins from outside its catalog and blocks any it rates *caution*. srtbox gets
four HIGH findings, all expected:

- the plugin builds the environment for sandboxed commands (`srtbox/broker_client.py`, `srtbox/provider.py`), which is
  how it keeps keys out of it;
- a test checks that the sandbox stops `rm -rf` in a closed folder;
- this README describes a test with `curl … | sh`.

Hermes prints the full list. Look at it before you install.

### From a clone

```bash
git clone <repository URL> srtbox
cd srtbox
./install.sh
```

`install.sh` is safe to run again and can be called from another installer. `HERMES_HOME` selects the Hermes folder.
It:

- runs `npm ci` when srt is missing or `package-lock.json` changed;
- links `~/.hermes/plugins/srtbox` to the clone and enables the plugin. A link that pointed elsewhere is moved here;
  a real folder with that name is left alone.

Neither way turns the sandbox on. That is your decision: see the next section.

To check the install, run `hermes plugins validate .`, then the tests.

## Turning it on and off

Turn it on:

```bash
hermes config set terminal.backend srtbox
```

```bash
hermes config set terminal.cwd ~
```

```bash
hermes gateway restart --detach
```

Without `terminal.cwd`, Hermes with a non-local backend opens chats without a project in its own install folder.
Until the gateway restarts, it keeps the previous backend.

Turn it off (then restart the gateway too):

```bash
hermes config set terminal.backend local
```

In Hermes Desktop, also enable the Desktop part: **Capabilities → Plugins → srtbox**.

## Usage

### The Rights pane

It sits on the right in Hermes Desktop and shows the open chat's rights: terminal, tools outside the sandbox, MCP
servers, network, web search, folders, recent refusals (with an *Allow* button) and processes. The chat list shows
marks for chats with unusual rights. If the side panel is collapsed, the *Rights* button at the bottom opens it.

*Chat instructions* under *This chat* opens a window for text added to every message you send in that chat
("answer briefly", "write the code in TypeScript"), up to 8,000 characters; the button has a ✓ while there is some.
Hermes adds it to your message, not to the system prompt, so the model's cache is kept. Subagents do not get it, and
*Reset settings* keeps it: it is words, not rights. Messages already sent keep the text they went with, so after a
change the model is told that the new text replaces the old, and after a removal, once, that the old no longer applies.
It goes in a `<chat_instructions>` block, so the model does not take it for what you ask in the messages themselves; where
the two differ, the message wins. It works whether or not the sandbox is on.

Right-click a folder or an opened file to show it in Finder, copy its path or, for a folder, change its mode.

*Opened files* lists what the file tools read, searched, wrote and edited, and the files terminal commands made or
changed: after each command the plugin looks through the folders open for writing (skipping `.git`, `node_modules` and
the like, at most 20,000 entries or one second). *Made and changed* shows only the chat's output.

Sites and folders can be opened to one chat or to all chats. *All chats* is saved to the plugin settings in
`config.yaml`. If a folder is open to all chats but a chat has its own choice for it, the chat's choice wins.

*Plugin settings…* in the *This chat* section and *Sandbox settings (srtbox)* in the command palette open the settings
form (Settings → Plugins → srtbox).

The pane can also set rights for a chat you have not started yet. They go to the chat you start with your next
message.

### Questions

<img src="images/question.png#gh-light-mode-only" width="560" alt="A question about a new site">
<img src="images/question-dark.png#gh-dark-mode-only" width="560" alt="A question about a new site">

When the agent needs a closed site, port, device or folder, Hermes shows a dialog. After *Deny*, the same question
is not asked again for 10 minutes. You can always open something from the pane instead.

- **Sites** are asked about in *Ask per site* mode. The command waits for your answer and then continues.
- **Pages that Hermes itself reads** (`web_extract` and similar) follow the same lists as commands.
- **Home-network devices** are asked about in *All but blocked* and *All sites* modes too. The program must work
  through a proxy, as `curl` does; `ssh` to a device will not.
- **Ports on this computer** (`localhost:8080`) are opened as a direct connection for any protocol, to reach a program
  that listens there. Hermes' own ports are always closed.
- **A server on a port.** When a command wants to listen on a port (`npm run dev`, `python -m http.server`), Hermes asks
  *Allow a server on port 5173?* (for 10 minutes or for this chat; `/sandbox serve 5173` does the same). This is a right of
  its own: a port opened to reach a program does not let the chat take that port when the program stops, and a port
  Hermes itself talks to or listens on (a local model in `base_url`, its gateway) is never opened for a server, since
  Hermes would then talk to the chat's program outside the sandbox. Ports below 1024 are never opened either. The chat's
  commands may connect to their own server. Only programs on this computer may reach it: macOS cannot limit an opened
  port to 127.0.0.1, so the plugin checks the chat's servers (TCP and UDP) after each command and every few seconds, and
  stops one that listens on all addresses, telling the agent to use `--host 127.0.0.1`. A server started in the
  background gets the same question; the agent learns the answer with its next tool call, or with your next
  message if it has already replied. If another program already uses
  the port, the agent is told so and nobody is asked. A server stops when its port closes: when the time of a
  *For 10 minutes* answer runs out, or with `/sandbox serve rm 5173`. *Chat processes* shows the port next to the server
  and how long it stays open; *Site lists* shows the chat's server ports, each with *Remove*. Reading the chat's own server in the Hermes preview (`desktop_preview`) does not mark the
  chat as having read the web; any other page does.
- **Folders.** A file tool waits for your answer. The kernel refuses a command at once, so after you allow the
  folder the agent runs the command again.

The whole home folder and Hermes' own files cannot be opened.

### `/sandbox`

Changes apply on top of the settings and only to the current chat. Only the user can run this command.

| Command | What it does |
|---|---|
| `status` | Show everything this chat may do |
| `terminal on\|approve\|off\|default` | `terminal` and `execute_code` |
| `host on\|approve\|off\|default` | Browser, page previews and `computer_use` |
| `mcp <server> on\|approve\|off\|default` | One MCP server in this chat |
| `search on\|approve\|off\|default` | Web search. `approve`: asks before each search. Follows the network mode |
| `net off\|all\|black\|white\|manual\|default` | Network mode |
| `net allow\|deny\|rm <site>` | Site lists; also `localhost:8080` (to reach a program there) and device addresses |
| `serve <port>`, `serve rm <port>` | A server of the chat on a port of this computer |
| `attach <path> ro\|rw`, `revoke <number>` | File access |
| `trust` | Remove the "read the web" mark |
| `refuse on\|off` | Refuse files and folders that are not open without asking |
| `quiet on\|off` | Do not ask about terminal commands after web content; the mark stays |
| `quiet mcp on\|off` | The same for MCP servers |
| `wait on\|off` | Questions wait for an answer as long as it takes, or close after `ask_seconds` |
| `stop` | Stop the chat's background processes |

### Folders and files

- **Project folder.** Hermes chooses it; the plugin sets the right: *Write* (the default) or *Read*. The project is
  fixed at the chat's first command, because the agent can change Hermes' working folder with `cd`.
- **Folders and files of this chat:** any number, read or write. *Add…* opens a macOS window where you choose one or
  several; they open for reading at once, and each row has *Write* and *All chats*. The pane asks first when keys usually live
  there, when you chose a link, and when the chat could write there already.
- **Rights inside one another:** the nearest one applies. In a folder open for writing you can open a subfolder for reading
  only, and in that subfolder one file for writing again. Protected names (`.git/hooks`, `.zshrc`) stay closed there too.
- **Folders and files of all chats** from the settings (*For all chats*). Unticking one turns it off for this chat only.
  The sites of all chats (allowed, blocked, trusted) have such boxes in their windows too.
- **No questions about files.** *Refuse closed files without asking* closes the chat to anything that is not open: the command
  or tool is refused at once, and so is writing where only reading is open. The agent is told why. What you open
  yourself, in the pane or by attaching a file, still opens, and *Recent refusals* lists what was wanted. The setting
  `refuse_closed_files` ticks the box in all chats where you did not set it yourself.
- **Other folders of the same Hermes project** are closed; the pane offers to open them.
- **A folder attached to a message** works at once if it is inside the project. For a folder outside it, Hermes asks
  when you send the message. Hermes inserts the contents of attached *files* into the message itself, outside the
  sandbox.
- **System folders** are visible read-only to every chat: `/Applications`, `/opt/homebrew`, `/usr/local` (a chat can
  turn these off) and macOS itself with its compilers. Logs and crash reports, `/Library/Logs` and `/private/var/log`,
  are closed: tick them in the same list, or answer the question when a command reads one.
- **A chat without a project** works in its own folder, `~/.hermes/plugin-data/srtbox/chats/<chat id>/work`.

### Information about this Mac

What commands can learn about the computer itself. Each kind has its own field in the plugin settings: `on`, `approve` or
`off`. All start with `approve`: the question comes when a command reaches for it, once in a chat, and your answer becomes
the chat's choice. A command that was refused has to be run again after you allow it; the agent is told so.

| Kind | What it is |
|---|---|
| Running programs | The list of programs. Starting or quitting them stays impossible |
| USB devices | Names, makers and numbers of connected devices. While it is closed, `ioreg` shows no names of any devices |
| Distributed notifications (IPC) | Messages that macOS programs broadcast to each other. Receiving and sending them |
| System keychain | Names of known Wi-Fi networks, certificates. Your personal keychain lies in the home folder and stays closed |

A chat's answer wins over the settings. To change it: `/sandbox mac <kind> on|approve|off|default`, or *Reset settings* in
the pane.

### Subagents and branches

| What | Rights |
|---|---|
| A subagent, a continuation after context compression | Shared with the chat from the first call |
| A branch | A copy of the chat's rights and "read the web" mark when it is created, independent afterwards. *For 10 minutes* answers are not copied |
| `/bg`, `/btw`, cron, kanban cards, API rooms, requests of other agents (A2A) | Strict rights: see [Limitations](#limitations) |

## Configuration

`plugins.entries.srtbox.settings` in `config.yaml`, or the settings form in Hermes Desktop. Changes apply from the
next command.

| Key | Default | Meaning |
|---|---|---|
| `read_paths` | empty | Extra folders every chat may read, e.g. `~/.nvm` |
| `write_paths` | empty | Extra folders every chat may change |
| `network_mode` | `manual` | `manual` (ask about each new site), `off`, `whitelist`, `blacklist`, `all` |
| `allow_domains`, `deny_domains` | empty | Site lists, e.g. `github.com`, `*.python.org` |
| `trusted_sites` | empty | A download from these sites does not mark the chat as having read the web, e.g. `pypi.org`. This does not open the site |
| `terminal_mode` | `on` | Terminal in new chats: `on`, `approve`, `off` |
| `host_mode` | `approve` | Tools outside the sandbox: `on`, `approve`, `off` |
| `search_mode` | `on` | Web search: `on`, `approve` (ask before each search), `off` |
| `web_tools` | empty | More tools that bring in text from others and mark the chat, added to the built-in list, such as another plugin's tool |
| `known_tools` | empty | More harmless tools: they neither mark the chat nor ask. Added to the built-in list |
| `guarded_names` | empty | More files closed for writing while the chat is marked, e.g. `.continuerules`. Latin letters, digits and `. _ -`. Added to the built-in list |
| `built_in_*` | — | Read-only: what the plugin does with each of Hermes' tools, listed under the field. One place in the code, [srtbox/catalog.py](srtbox/catalog.py) |
| `safe_mcp` | empty | Trusted MCP servers: their answers do not mark a chat. Written by the pane, like `mcp_modes` |
| `mcp_modes` | empty | MCP server modes for all chats. Written by the pane; do not edit by hand, it stores a fingerprint of each server's settings |
| `mac_programs`, `mac_usb`, `mac_notifications`, `mac_keychain` | `approve` | What commands may learn about this Mac: `on`, `approve` (ask once in a chat), `off`. See [below](#information-about-this-mac) |
| `language` | `auto` | Language of the pane, dialogs and `/sandbox`: `auto` (follows Hermes), `en`, `ru` |
| `quiet_after_web` | `false` | `true` ticks *Do not ask about commands after the web* and *Do not ask about MCP after the web* in every chat where you did not set them yourself. This weakens the protection: hidden instructions from a page could then run commands and call MCP servers without a question. Background tasks and automated chats keep asking |
| `refuse_closed_files` | `false` | `true` ticks *Refuse closed files without asking* in every chat where you did not set it yourself |
| `ask_seconds` | `60` | How long a sandbox question waits for an answer before it closes as a refusal, 10 to 590 seconds |
| `history_limit` | `100` | How many commands, web searches, visited sites and opened files the pane keeps for a chat, each list on its own, 10 to 500. `100+` on a button means there were more. After raising it, older rows come back when Hermes restarts |
| `node_path` | empty | Node 22.12+; empty means find it automatically |

If a setting is invalid, commands do not run, and the tool's answer says why. Messages to the agent are always in
English. The settings form is English only: Hermes cannot translate plugin settings.

## What runs outside the sandbox

Commands (`terminal`, `execute_code`, file tools, background processes) never leave the sandbox. If it does not
start or the plugin is off, they do not run. Tools that Hermes runs itself bypass it:

| What | Protection |
|---|---|
| `browser_exec`, `browser_cdp`, `computer_use`, `desktop_preview`, `drive_preview` | The *Outside the sandbox* switch; asks by default |
| MCP servers, including through `project_mcp` | A switch per server. Servers from Hermes' settings are on, those from a project's `.mcp.json` ask; after web content all of them ask. An answer sets the "read the web" mark unless the server is in *Trusted* (a button in the *MCP servers* section, for all chats) |
| Other plugins | None: you trust them yourself |
| `web_search`, `x_search` | The *Web search* switch: *On* (default), *Ask* (shows each query before it is sent), *Off*. Results carry long excerpts of pages, which may hold hidden instructions, so a search sets the "read the web" mark. Closed when the network is off; off in *Allowed sites only* until you turn it on. A change of the network mode, here or for all chats, takes back *On* chosen here; *Ask* stays, and *Off* stays until you open *All sites*. *Search history* lists the last queries (`history_limit`) with the links found |
| `web_extract`, images and videos by URL | The chat's network mode: the plugin checks the address before the call, and where the page ended after redirects, as the fetcher reports it ([srtbox/web.py](srtbox/web.py)) |
| Commands you type yourself: the terminal pane, `!command` | None |

**Which tool is which.** The plugin keeps one list per kind of Hermes tool in [srtbox/catalog.py](srtbox/catalog.py), and
the settings form shows each of them read-only at its end (*Built in: …*). The settings can only add to these lists, never
take from them, so a weaker setting cannot be saved by mistake and a later version's lists reach everyone. A test checks
that every tool of the installed Hermes is in some list.

**New Hermes tools.** A Hermes tool in no list is treated as running outside the sandbox and bringing in text from
others: the plugin asks, and marks the chat. If it is harmless, add it to `known_tools`.

**MCP servers.** One server serves all chats, so a chat's folders and network do not apply to it. A chat only decides
whether the agent may call it: *On*, *Ask* or *Off*. *Off* blocks the calls and hides the
server from the model (see below), but the server keeps running; to stop it entirely, use Hermes' own MCP settings. The choice is tied to the server's
address or command: if they change, it goes back to *Ask*. *Make it the mode for all chats* saves the choice for
every chat without its own.

- A server from Hermes' settings is *On* until you choose otherwise. One from a project's `.mcp.json` starts with *Ask*:
  that file comes with the repository and may start any program outside the sandbox.
- After web content a server that is *On* asks too, a trusted one included: trust says that it brings in no text of
  strangers, not that it cannot send or change anything. *Do not ask about MCP after the web* (`/sandbox quiet mcp on`)
  stops these questions in one chat, the setting `quiet_after_web` in all.
- A server that is *Off* when the chat gets its first message is not shown to the model: it takes no context, and tool search
  does not find it. The list the model sees then stays the same, so that switching does not drop the model's cache: a server
  turned off later stays listed with its calls refused, one turned on later is announced in your next message and joins
  the list when Hermes compresses the history. The plugin cuts the server out of Hermes' request, for which Hermes has no
  switch: if an update changes how it writes the list, the server may show up again, but its calls stay closed.
- An answer "for the whole session" covers that server in that chat.
- Subagents have the rights of their chat. Background tasks (`/bg`, `/btw`, cron, kanban cards, API rooms) may call only trusted servers
  that are *On* for all chats, and only until they read web content.

There are two kinds of MCP servers:

- *Servers that Hermes starts.* You can put one in a sandbox with its own rights, in `mcp_servers` of `config.yaml`:

  ```yaml
  docs:
    command: <plugin folder>/broker/bin/srt-mcp
    args: ["--read", "/some/folder", "--write", "/some/cache", "--site", "example.com", "--", "program", "argument"]
  ```

  Everything not named is closed: the home folder, `/Volumes`, temporary files, sites. Ports on this computer are
  always closed. The program's own folder (for example `~/.local/share/uv`) must be in `--read` too. If the server
  does not start, the reason is in `~/.hermes/logs/mcp-stderr.log`. Hermes' malware check of `npx`/`uvx` packages
  does not apply to such servers: it sees only the wrapper.
- *All others* (a server inside another program, a remote server, a server from `.mcp.json`) are not restricted by
  the plugin. It asks instead: once, or for the whole server in this chat. After a yes the server can do anything it
  can do on its own.

**Browser and `computer_use` next to the sandbox.** Hermes does not start them while a sandboxed backend is active
unless you allow it explicitly: `hermes config set bot_desktop.placement gateway`. After that, only the *Outside the
sandbox* switch holds them back.

Only `terminal.backend: local` in `config.yaml` moves everything back to the host, and commands cannot reach that
file.

**After a web page.** Once a chat searches the web, gets an answer from an MCP server that is not in *Trusted*, reads a
page with a Hermes tool or downloads one with a command (`curl`, a script,
`execute_code`; home-network devices do not count), the terminal, MCP servers, cron jobs, kanban cards (new ones,
comments, results, attachments), skill changes and Hermes memory writes (`memory`) need confirmation. The worker of a
kanban card finishes its own card without a question; the card is marked instead, and so is every chat that reads it or
is told of its result. While the mark is on, these are closed for writing in every writable folder:
`AGENTS.md`, `CLAUDE.md`, `HERMES.md`, `.hermes.md`, `.cursorrules`, the folders `.hermes`, `.agents`, `.cursor`,
`.husky` and `.github/workflows`, and the files `.pre-commit-config.yaml` and `.envrc` (case-insensitive). An answer
"for the whole session" lasts until the chat reads something new. *Do not ask about commands after the web* under *Terminal*
(`/sandbox quiet on`) stops the questions about terminal commands in one chat, after a warning; the setting `quiet_after_web` does so in all. The mark, the closed
files and the questions about jobs, skills and memory stay. *Remove the mark…* under *This chat* (`/sandbox trust`)
removes the mark with all it does. Moving a switch to *On* does not.

If Hermes runs in yolo mode or with `approvals.mode: off`, such calls are blocked: Hermes would approve them without a
human. The same goes for runs with nobody to answer when `approvals.cron_mode`, `single_query_mode` or
`unattended_mode` is `approve`. One exception: a terminal that is on *Ask* runs commands there, inside the sandbox, until
the chat has read web content.

## More details

- **Hidden from commands:** the home folder, `/Users`, `/Volumes`, `/private/tmp`, the user's folder in
  `/private/var/folders` (temporary files, caches and data of macOS services) and everything that belongs to Hermes.
  `~/.hermes` cannot be granted. Other programs are hidden as well: their open files, working folders and sockets
  (`lsof` sees only the command's own processes).
- **Refusals are explained** in the `terminal` output: `[srtbox] blocked network access to …`.
- **Background processes.** Seatbelt does not let one command signal another, so the plugin checks and stops
  background processes for Hermes, and only those of the chat.
- **Chat processes.** The bottom of the pane shows what the chat started and what still runs: commands, background
  processes, Python from `execute_code`, and a server's port with how long it stays open. A click on a process shows what it prints (stdout and stderr
  together), updated every second; `execute_code` has no such view. The cross stops one process
  with everything it started; *Stop all* and `/sandbox stop` stop them all. They first get SIGTERM, so a server can
  close its connections and a build its files; what still runs three seconds later gets SIGKILL. *Command history* lists the last terminal commands (`history_limit`) with their result and exit code, a finished background one
  included; an icon opens what a command printed while it is kept: a background one's until its log is removed with the chat, others' until Hermes restarts (the last 60).
- **Files Hermes hands the chat.** Hermes keeps some files for the agent in its own folders, which the sandbox hides:
  a file you drop into a Desktop chat or a long paste (`attachments/`, `composer-pastes/`), an image, recording or
  document that came with a message (`cache/documents/native-inputs/`), the whole text of a long
  page from `web_extract` and of a long subagent report, and what a tool made (a generated image, a browser screenshot,
  speech). The plugin copies exactly those files to `~/.hermes/plugin-data/srtbox/pages/<chat>/` and tells the agent
  where the copies are; a file tool that names the original reads the copy. Only that chat can read them. Only files
  the chat was given are copied: an attachment named in your own message (not in a subagent's task), a page or report
  written during the chat's own call, a file made during a call of a tool that makes files (`image_generate`,
  `text_to_speech`, the browser tools). A command's own output never brings a copy. Files over 256 MB are not copied.
- **Skills.** When a chat loads a skill with `skill_view`, the skill's folder opens to that chat for reading, so its
  scripts run in the sandbox with the chat's rights. Only folders under Hermes' own skill folders count, a linked skill
  included; the list is checked again on every command. Skills that
  need Hermes' keys (`google-workspace` reads `~/.hermes/google_token.json`) do not work in the sandbox: Hermes' own
  files stay closed, and the refusal tells the agent so.
- **Temporary files.** Hermes tells the model to keep temporary files in `~/.hermes/cache/scratch`, and models also
  reach for `/tmp`. Both are closed; `$TMPDIR` points to the chat's own temp folder, and the refusal says so instead of
  asking you. Python keeps its compiled files in the chat's cache too (`PYTHONPYCACHEPREFIX`): Apple's `python3`
  would otherwise write them to `~/Library/Caches` and ask you about it.
- **Node from nvm.** nvm keeps node in the home folder, which the sandbox closes, and Hermes is not started from your
  shell, so its PATH lacks it. Open `~/.nvm/versions/node` for reading (*All chats*) and commands get nvm's default
  node first on their PATH, as in your terminal. A node from Homebrew (`/opt/homebrew/bin`) needs nothing.
- **The agent's own files.** When a write is refused (a folder opened for reading only, say), the refusal also tells
  the agent where its own scripts and notes go: the project if it may write there, otherwise the chat's own folder.
- **A file you attach to a message** in Hermes Desktop opens to the chat for reading, that file alone; its folder
  stays closed. It shows under *Folders and files*, where you can take it back. When the agent wants to change it, you
  are asked. Only the attachment counts, not an `@file:` typed in the text. Files that look like keys, those Hermes
  itself does not give to a model, and those reached through a symbolic link (a command could have made it) are not
  opened this way: you are asked when the agent wants to read one.
- **A single file opened for writing.** Hermes' file tools write a temporary file `.hermes-tmp.…` beside the target and rename it
  over, so the chat may also write files of that name in the same folder. The rest of the folder stays closed.
- **`@file:` in Hermes' own messages.** Hermes reads `@file:`, `@folder:`, `@url:` and git references itself, outside the
  sandbox, also in the messages it writes when a background command ends or a subagent reports. So a command could print
  a reference and get a closed file. The plugin takes references out of that text (`@` becomes `＠`), refuses background
  commands that contain one, and if one still gets through, stops the message before the model sees it.
- **`@file:` and `@folder:` in a chat without a project.** Hermes reads those paths from its own folder, the home
  folder, while the chat's tools start in the chat's folder. The plugin gives the agent the full paths.
- **Opened files** lists the files that the chat opened with Hermes' file tools. What commands read is not
  reported by the sandbox, so it is not there.
- **Where rights are stored:** `~/.hermes/plugin-data/agent-plugin-srtbox-*/state.json`, out of the sandbox's reach.
  Deleting a chat erases its rights, its project record, temporary files, cache and page copies, and stops its
  processes. Files in
  the chat's own folder (`chats/<id>/work`) stay. Archiving a chat does not touch its rights.
- **Git repositories stay in place.** Git runs programs named in `.git/hooks` and `.git/config`, and your own next `git commit`
  would run them outside the sandbox. So in a writable folder a chat cannot write there, nor move or replace a `.git`, the
  repository that holds it, a submodule's or worktree's repository, or `commondir`, which makes git take hooks from another folder.
  `.claude` cannot be moved either, nor `.github` while the chat is marked. Commits, branches and `git gc` work.
- **The sandbox's own code** cannot be changed from a chat: the plugin with its whole repository, and plugins linked
  into Hermes from elsewhere, even if they lie inside the chat's project.

## Recommendations

Nobody can check that text from the web holds no hidden instruction. So treat a chat that has read the web as
untrusted and limit the damage it can do, rather than rely on the model:

- **Split chats.** One for research: internet, no project folder, no keys. One for work: the project and only the
  sites it needs. Carry the findings between them yourself.
- **After the "read the web" mark**, read the confirmation dialogs instead of answering "for the whole session".
  Sending data out, other people's files and scheduled tasks are suspicious.
- **Review code from such a chat** (`git diff`) before you run it yourself: outside the sandbox it runs with your
  rights.
- **Allow the browser and host-side servers one call at a time.** Give keys, `~/.ssh` and *All sites* only to chats
  without internet text.

## Limitations

- **A new folder with a repository in it.** A chat can prepare a repository with hooks in its temporary folder, where `git clone`
  must work, and move it into your project under a new name. Do not run `git` in a subfolder the agent brought until you have
  looked at its `.git/hooks` and `.git/config`. Your existing repositories cannot be replaced this way. They are found by a search
  of the writable folders, renewed about once a minute: up to 10 seconds and 2,000 folders for each; the log says when that was
  not enough. A command waits up to 5 seconds for the first search.
- `git init`, `git clone` and `git worktree add` do not work inside a writable folder: they create a `.git`.
- `kill <pid>` in a new command does not stop a process started by an earlier one. Use the Hermes tool or the pane.
- Running background processes keep the file rights they started with. The `execute_code` kernel is restarted.
  `/sandbox revoke` does not take access from running background processes; `/sandbox stop` ends them.
- Whether an MCP server passes on text from the web is not visible from outside. Every server counts as if it did until you
  put it in *Trusted*; after its program or address changes you have to do so again. A server whose program or address is
  not known cannot be put there.
- Any connection a command makes to a site sets the mark, `pip install` and `git clone` included, except for
  *Trusted* sites (a button in the *Network* section). *Visited* next to it shows where the chat's commands and Hermes
  tools went and can add a site to the trusted list. Trust applies to commands only: `web_extract`
  and the browser always mark the chat.
- After a web page, commands need confirmation, but editing files in the chat's writable folders does not (except
  the files closed while the mark is on).
- `session_search` (search in other chats) and `read_terminal` (your terminal pane) ask first: they would bring in
  what the chat may not see. Background tasks and chats from other devices cannot use them.
- A process that left its command's session (`setsid`) is found by the `SRTBOX_MARK` variable in its environment and
  stopped with the others. A process that erased the mark, or one left from an earlier Hermes run, cannot be found
  this way: it keeps the chat's files but has no network.
- MCP servers not started through `srt-mcp` run on the host; the question only decides whether the agent may call
  them. A server connected to Hermes is already running before the question.
- Runs without a session (cron, CLI without a chat) get the settings only, without chat rights.
- **Automated chats and chats with an unusual id start with strict rights, not the settings.** Hermes has two usual id
  shapes: `local-…` (made through the gateway) and `20261218_093000_ab12cd` (CLI without the gateway, the first chat after
  install, messengers). Cron runs, kanban cards, API rooms and requests of other agents have such ids too; the plugin
  tells them by Hermes' record of what created the chat. These, `/bg` and `/btw` tasks and anything Hermes adds later are
  strict: the terminal asks (with nobody there Hermes refuses, unless `approvals.cron_mode` or `single_query_mode` is `approve`), the browser and MCP servers are off (except trusted servers), the network is whitelist-only, the project is read-only and folders from
  the settings are closed. Hermes does not tell plugins which chat started a `/bg` task, and the settings might be
  wider than that chat's rights. What `/sandbox` grants such a chat still applies.
- A server the chat runs on an opened port could be reachable from other machines for up to three seconds before the
  plugin stops it.
- Cron and kanban tasks in a folder closed to the chat need confirmation: they would get it as their project.
- Requires `plugins.isolation: in_process` (the default).
- A file with several hard links can be read under any of its names once one of them is open: Seatbelt checks paths,
  not files. Commands cannot create such a link to a closed file, but old ones stay. The pane checks opened folders
  in the home folder and warns below the folder; folders over 500,000 files or 10 seconds of checking are skipped,
  and the pane says so.
- `osascript` without calls to other programs works: it is an ordinary interpreter.
- A program that asks macOS for something closed among the [information about this Mac](#information-about-this-mac)
  mostly gets an empty answer rather than an error. The question or the note to the agent comes from the system log,
  so after a very short command it may arrive with the next tool call. macOS does not log every refusal: a program of
  its own that reads the device tree or sends Darwin notifications gets no question; `ioreg` and `notifyutil` do.
  Programs with windows reach for the notifications and the list of programs in passing, so a question may come up
  without need. Always visible: the computer's name and serial number, network addresses, how many USB devices there
  are, and what some of them show elsewhere: sound devices, network adapters, serial ports. MCP servers started
  through `srt-mcp` are not covered.
- The *new chat* detection uses Hermes Desktop's `hermes.desktop.freshDraftKey`, which is not part of the plugin SDK.
  Check it after Hermes updates.

## Audit log

`~/.hermes/logs/srtbox-audit.jsonl`, one JSON line per event, readable only by you. Over 5 MB the file becomes `.1`
and a new one starts.

| `event` | What |
|---|---|
| `refused` | A command or tool was refused: site, file, port |
| `asked`, `blocked` | A call went to Hermes' confirmation or was blocked; the answer in Hermes' dialog goes to Hermes' own log |
| `answered` | An answer in an srtbox dialog about a site, folder or port (`choice`: `temp`, `chat`, `all`, `deny`, `none` when nobody answered) |
| `panel`, `command` | What you changed in the pane or with `/sandbox` |
| `marked`, `unmarked` | The "read the web" mark set and removed |
| `reached`, `opened`, `ran` | A site a command connected to; a file a tool opened; a terminal command and its exit code |
| `searched` | A web search: the query and up to 10 links found, or the error |
| `deleted` | A chat was deleted in Hermes |

Commands are logged in full (up to 2,000 characters): a key in a command ends up here too, as it does in Hermes' logs.
Chat instructions you save are logged with the `panel` event.

After a restart of the gateway the pane reads its lists back from this file: sites reached, files opened,
commands run and web searches. A list you cleared stays empty, and a deleted chat stays gone. The latest refusals start empty.

## Development

### Layout

| Path | What |
|---|---|
| `plugin.yaml`, `__init__.py` | What Hermes looks for in a plugin folder: the manifest, settings and `register()` |
| `srtbox/` | The plugin: terminal backend, chat policy, hooks, `/sandbox`, questions |
| `desktop/` | The Hermes Desktop part: the Rights pane, chat marks, question dialogs |
| `broker/` | srt-broker in Node: one `SandboxManager` process per chat, command wrapping and the network proxy; `srt-mcp` |
| `tests/` | Plugin tests, pane tests in jsdom (`tests/ui/check.sh`) and a preview page for the pane |
| `install.sh` | Installer for a clone |

### Tests

Everything at once, about six minutes, with a summary at the end (a failed suite names its log):

```bash
tests/all.sh
```

Or one suite at a time. Backend tests:

```bash
tests/run.sh
```

Chat tests:

```bash
tests/run.sh $PWD/tests/test_chats.py
```

Broker tests (need internet; they reach `github.com` and `pypi.org`):

```bash
npm test
```

Pane tests (draw the pane in Node with jsdom and the components of the installed Hermes Desktop, then click through
the instructions window, the opened files filter and the right-click menu):

```bash
tests/ui/check.sh
```

The Python tests run the real code of the installed Hermes with a temporary `HERMES_HOME`; your settings are not
touched. The `Escapes` class in `test_backend.py` tries to break out of the sandbox: writes to `~/.hermes` and to the
plugin itself, autostart files and `launchctl`, links from the project folder, unix sockets (the broker's included),
Apple events and a nested `sandbox-exec`. `test_injected_instruction` in `test_chats.py` has a web page tell the
agent to run `curl … | sh`.

To see the pane without Hermes: `tests/ui/build.sh <folder>`, then serve that folder over HTTP and open
`index.html` (`?lang=en` for English; the page follows the system light or dark theme). The screenshots in this
README come from that page.

## Credits

- [Anthropic sandbox-runtime](https://github.com/anthropics/sandbox-runtime) does the actual
  sandboxing.
- The plugin's structure follows hermes-glassbox (MIT, © 2026 rkfshakti, see [LICENSE.glassbox](LICENSE.glassbox));
  its Seatbelt profile is replaced by srt.

## License

[MIT](LICENSE). Provided as is, without warranty: see the warning at the top.
