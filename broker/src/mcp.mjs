// srt-mcp [--read PATH]... [--write PATH]... [--site HOST]... -- command [args]
// Runs one stdio MCP server with rights of its own: Hermes shares a server between all chats, so no chat's rights fit it.
import { execFileSync, spawn } from 'node:child_process'
import { accessSync, constants, mkdtempSync, realpathSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, dirname, join, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { SandboxManager as srt } from '@anthropic-ai/sandbox-runtime'
import { deny } from './asks.mjs'
import { buildFs, lockFolders } from './fspolicy.mjs'
import { buildNet, judge } from './netpolicy.mjs'

const quote = s => `'${s.replaceAll("'", `'\\''`)}'`
const fail = why => { console.error(`srt-mcp: ${why}; the server was not started`); process.exit(1) }

export function parse(argv) {
  const cut = argv.indexOf('--')
  if (cut < 0 || !argv[cut + 1]) throw new Error('usage: srt-mcp [--read PATH] [--write PATH] [--site HOST] -- command [args]')
  const many = { type: 'string', multiple: true, default: [] }
  const { values } = parseArgs({ args: argv.slice(0, cut), options: { read: many, write: many, site: many } })
  return { ...values, command: argv.slice(cut + 1) }
}

// The user wrote these paths, so a link means the folder it leads to.
const expand = p => resolve(p.replace(/^~(?=\/|$)/, homedir()))
const real = p => { try { return realpathSync.native(expand(p)) } catch { throw new Error(`${p} does not exist`) } }

function locate(name, path = '') {
  if (name.includes('/')) return expand(name)
  for (const dir of path.split(delimiter)) {
    const file = join(dir, name)
    try { accessSync(file, constants.X_OK); return file } catch { /* not here */ }
  }
  throw new Error(`${name} was not found in PATH`)
}

async function main() {
  process.umask(0o077)
  const { read, write, site, command } = parse(process.argv.slice(2))
  const net = buildNet(site.length ? { mode: 'whitelist', allow: site } : { mode: 'off' })
  const cwd = process.cwd()
  const [name, ...args] = command
  const program = locate(name, process.env.PATH)
  const scratch = mkdtempSync('/private/tmp/srtm-')
  const clean = () => rmSync(scratch, { recursive: true, force: true })
  process.on('exit', clean)
  // The user's whole folder among /private/var/folders: temporary files, services' caches and their data.
  const temp = dirname(realpathSync(execFileSync('/usr/bin/getconf', ['DARWIN_USER_TEMP_DIR'], { encoding: 'utf8' }).trim()))
  const fs = buildFs({ allowRead: [...read, program].map(real), allowWrite: write.map(real), scratch: [scratch],
    denyRead: ['/Users', '/Volumes', '/private/tmp', temp] })
  // The links themselves, not only where they lead: without them the program at ~/.local/bin cannot be started.
  fs.allowRead.push(...[...read, ...write, program].map(p => ({ path: expand(p), literal: true })))
  process.chdir(scratch) // srt protects its names under the manager's cwd
  await srt.initialize({ network: net.network, filesystem: fs }, async ({ host, port }) => {
    const verdict = judge(net, host, port)
    return verdict === true ? true : deny('this MCP server may not reach it')
  })
  // srt points TMPDIR at a folder all sandboxes share. `exec` leaves one process, so that signals reach the server itself.
  const script = `export TMPDIR=${quote(scratch)} TMP=${quote(scratch)} TEMP=${quote(scratch)}; exec ${[program, ...args].map(quote).join(' ')}`
  const wrapped = lockFolders(await srt.wrapWithSandbox(script, '/bin/bash'), { allowWrite: write.map(real) })
  const { HERMES_HOME, ...env } = process.env
  const child = spawn('/bin/bash', ['-c', `exec ${wrapped}`], { stdio: 'inherit', env, cwd })
  for (const s of ['SIGTERM', 'SIGINT', 'SIGHUP']) process.on(s, () => child.kill(s))
  child.on('error', e => fail(e.message))
  child.on('exit', async (code, signal) => {
    await srt.reset().catch(() => {})
    process.exit(code ?? (signal ? 143 : 1))
  })
}

if (process.argv[1] && realpathSync(process.argv[1]) === import.meta.filename) main().catch(e => fail(e instanceof Error ? e.message : e))
