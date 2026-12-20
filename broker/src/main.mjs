#!/usr/bin/env node
// srt-broker --socket <path> [--idle-minutes N] [--ask-timeout-s N]. Lives as long as its stdin stays open.
import { dirname, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { startBroker } from './broker.mjs'

const { values } = parseArgs({ options: { socket: { type: 'string' }, 'idle-minutes': { type: 'string' }, 'ask-timeout-s': { type: 'string' } } })
const num = (name, dflt) => {
  if (values[name] === undefined) return dflt
  const n = Number(values[name])
  if (!(n > 0)) { console.error(`--${name} must be a positive number`); process.exit(2) }
  return n
}
if (!values.socket) { console.error('usage: srt-broker --socket <path> [--idle-minutes 30] [--ask-timeout-s 90]'); process.exit(2) }
process.umask(0o077)
const socketPath = resolve(values.socket)
try {
  // srt anchors its own protected names at our cwd. Started from / or a project they would also cover the chat's
  // scratch dir and break `git clone` there; fspolicy.mjs protects the granted folders instead.
  process.chdir(dirname(socketPath))
  const broker = await startBroker({
    socketPath, idleMs: num('idle-minutes', 30) * 60_000, askTimeoutMs: num('ask-timeout-s', 90) * 1000,
    log: m => console.error(`srt-broker: ${m}`), onExit: () => process.exit(0),
  })
  // The parent holds our stdin: when it dies, even by SIGKILL, the pipe ends and so do we.
  process.stdin.on('end', () => broker.close('parent gone')).on('error', () => broker.close('parent gone')).resume()
  for (const s of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(s, () => broker.close(s))
  console.log('ready')
} catch (e) {
  console.error(`srt-broker: ${e instanceof Error ? e.message : e}`)
  process.exit(1)
}
