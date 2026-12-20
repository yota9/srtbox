#!/bin/sh
# Connects srtbox to Hermes: installs srt for the broker, links the plugin, enables it. Safe to run again; never
# replaces what it did not make. It does not turn the sandbox on: that is yours to decide (see README.md).
set -eu
here=$(cd "$(dirname "$0")" && pwd -P)
home=${HERMES_HOME:-$HOME/.hermes}
say() { echo "srtbox: $*"; }
note() { echo "! srtbox: $*"; }

[ "$(uname -s)" = Darwin ] || { note "works on macOS only"; exit 1; }
command -v sandbox-exec >/dev/null || { note "sandbox-exec was not found"; exit 1; }
command -v hermes >/dev/null || { note "hermes was not found"; exit 1; }

# Node 22.12+, found the way the plugin finds it: Hermes' own copy changes its folder with each update.
npm=
for node in $(ls -d "$home"/tools/node-*/bin/node 2>/dev/null | sort -r) "$(command -v node || true)" /opt/homebrew/bin/node /usr/local/bin/node; do
  [ -x "$node" ] && "$node" -e '[a,b]=process.versions.node.split(".");process.exit(a>22||a==22&&b>=12?0:1)' 2>/dev/null || continue
  npm=$(dirname "$node")/npm; [ -x "$npm" ] || npm=$(command -v npm || true)
  [ -n "$npm" ] && PATH=$(dirname "$node"):$PATH && break
done
if [ -z "$npm" ]; then
  note "Node 22.12 or newer with npm was not found: the sandbox cannot start"
else
  lock=$here/node_modules/.package-lock.json
  # Again when package-lock.json changed: srt's version is pinned there.
  if [ ! -f "$lock" ] || [ "$here/package-lock.json" -nt "$lock" ]; then
    (cd "$here" && "$npm" ci --no-audit --no-fund) && say "srt installed" || note "npm ci failed: the sandbox will not start"
  else
    say "srt already installed"
  fi
fi

mkdir -p "$home/plugins"
target=$home/plugins/srtbox
# Compared as written: a link that gets here through another link breaks when that one is removed.
if [ -L "$target" ] && [ "$(readlink "$target")" != "$here" ]; then
  say "link moved from $(readlink "$target")"; rm "$target"
fi
if [ "$(cd "$target" 2>/dev/null && pwd -P)" = "$here" ] && [ ! -L "$target" ]; then
  hermes plugins enable srtbox >/dev/null && say "enabled (installed by hermes plugins install)"
elif [ -e "$target" ] && [ ! -L "$target" ]; then
  note "$target is a folder of its own, left alone"
else
  [ -L "$target" ] || ln -s "$here" "$target"
  hermes plugins enable srtbox >/dev/null && say "linked and enabled"
fi

[ "$(hermes config get terminal.backend 2>/dev/null || true)" = srtbox ] || note "the sandbox is off: see README.md, \"Turning it on and off\""
