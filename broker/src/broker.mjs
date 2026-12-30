// The broker: one SandboxManager, one client, JSON lines over a private unix socket. See ../README.md.
import { chmodSync, lstatSync, rmdirSync, rmSync, statSync } from 'node:fs'
import { createServer } from 'node:net'
import { dirname } from 'node:path'
import { SandboxManager as srt } from '@anthropic-ai/sandbox-runtime'
import { Asks, deny } from './asks.mjs'
import { buildFs, lockFolders } from './fspolicy.mjs'
import { buildNet, judge } from './netpolicy.mjs'
import { tagSuffix, watchRefusals } from './refusals.mjs'

export const PROTOCOL = 1
const MAX_LINE = 4 * 1024 * 1024
const CMD_ID = /^[\w.-]{1,64}$/
const SHELLS = ['/bin/bash', '/bin/zsh', '/bin/sh']

const portList = (ports, name) => {
  if (!Array.isArray(ports) || ports.length > 64 || ports.some(p => !Number.isInteger(p) || p < 1 || p > 65535)) throw new Error(`${name} must be a list of port numbers`)
  return [...new Set(ports)]
}

/**
 * Opens single ports of this machine to one command. srt can only open all of localhost, the Hermes gateway included, so its
 * own rule for the proxy port is repeated for each port, quoted the way srt quoted it. `ports`: the command may connect there.
 * `listen`: it may also run a server there. Kept apart: a port the user lets a chat reach (a model server, say) must not let
 * the chat take that port when the program stops. Seatbelt cannot tell 127.0.0.1 from all addresses when binding: the plugin
 * stops a server that listens beyond this computer.
 */
/**
 * Hides other programs from a command: their open files, working folders and sockets (lsof showed them all). Its own processes
 * stay visible. Added after srt's rules, which Seatbelt reads last-wins.
 */
export function hideOthers(wrapped) {
  const rules = wrapped.match(/\(allow process-info\* \(target same-sandbox\)\)/g) ?? []
  if (rules.length !== 1) throw new Error('this srt release writes its process rules differently; the command was not run')
  return wrapped.replace(rules[0], () => [rules[0], '(deny process-info* (target others))', '(allow process-info* (target same-sandbox))'].join('\n'))
}

// What srt lets every command learn about this Mac. The user opens each kind apart; the names are those of MAC in policy.py.
const service = (...names) => ({ names, rules: [`mach-lookup ${names.map(n => `(global-name "${n}")`).join(' ')}`] })
const props = (...names) => names.map(n => `(iokit-property "${n}")`).join(' ')
const notifications = service('com.apple.distributed_notifications@Uv3'), programs = service('com.apple.coreservices.launchservicesd')
const MAC = {
  // Broadcasts between programs, with no sender one could check. Denying distributed-notification-post alone lets them out.
  // Darwin notifications are the older broadcasts, a bare name. Most programs reach for them in passing: closed without the tag.
  notifications: { names: [...notifications.names, 'com.apple.system.notification_center'], rules: notifications.rules, quiet: ['mach-lookup (global-name "com.apple.system.notification_center")'] },
  keychain: service('com.apple.SecurityServer', 'com.apple.securityd.xpc'),
  programs: { names: programs.names, rules: [...programs.rules, 'sysctl-read (sysctl-name-prefix "kern.proc.")'] },
  // The devices, what is made of them (keyboards, keys, mice) and the names in the device tree. Names can only be closed for all
  // devices at once, and macOS does not log that refusal.
  usb: {
    rules: ['iokit-get-properties (iokit-registry-entry-class "IOUSBHostDevice") (iokit-registry-entry-class "IOUSBHostInterface") '
      + props('Product', 'ProductID', 'VendorID', 'SerialNumber', 'Manufacturer', 'Metadata', 'USB Product Name', 'USB Vendor Name', 'USB Serial Number', 'kUSBProductString', 'kUSBVendorString', 'kUSBSerialNumberString')],
    quiet: ['syscall-mig (kernel-mig-routine io_registry_entry_get_name io_registry_entry_get_name_in_plane io_registry_entry_get_path io_registry_entry_get_path_ool)'],
  },
}

/** Closes all of it but the kinds in *open*. */
export function hideMac(wrapped, open = []) {
  if (!Array.isArray(open) || !open.every(k => Object.hasOwn(MAC, k))) throw new Error(`mac_open must be a list of ${Object.keys(MAC).join(', ')}`)
  const closed = Object.entries(MAC).filter(([kind]) => !open.includes(kind)).map(([, m]) => m)
  if (!closed.length) return wrapped
  const rules = ['(allow iokit-get-properties)', '(sysctl-name-prefix "kern.proc.all")', ...Object.values(MAC).flatMap(m => m.names ?? []).map(n => `(global-name "${n}")`)]
  if (!rules.every(text => wrapped.split(text).length === 2)) throw new Error('this srt release writes its rules for macOS services differently; the command was not run')
  // After the last of srt's rules about these: Seatbelt reads last-wins.
  const last = wrapped.indexOf('\n', wrapped.indexOf('(global-name "com.apple.SecurityServer")'))
  if (last < Math.max(...rules.map(text => wrapped.indexOf(text)))) throw new Error('this srt release orders its rules differently; the command was not run')
  const tag = wrapped.match(/\(deny default (\(with message "CMD64_[A-Za-z0-9+/=]+_END_\w+_SBX"\))\)/)?.[1] // without it nobody learns of a refusal
  if (!tag) throw new Error('this srt release tags its rules differently; the command was not run')
  return [wrapped.slice(0, last), ...closed.flatMap(m => [...m.rules.map(r => `(deny ${r} ${tag})`), ...(m.quiet ?? []).map(r => `(deny ${r})`)])].join('\n') + wrapped.slice(last)
}

export function openPorts(wrapped, ports, listen = []) {
  ports = portList(ports, 'local_ports'); listen = portList(listen, 'listen_ports')
  if (listen.some(p => p < 1024)) throw new Error('listen_ports must be 1024 or above')
  if (!ports.length && !listen.length) return wrapped
  const rules = wrapped.match(/\(allow network-outbound \(remote ip "localhost:\d+"\)\)/g) ?? []
  if (rules.length !== 1) throw new Error('this srt release writes its network rules differently; a port cannot be opened')
  const open = [...new Set([...ports, ...listen])].map(p => rules[0].replace(/localhost:\d+/, `localhost:${p}`))
  for (const p of listen) open.push(`(allow network-bind (local ip "localhost:${p}"))`, `(allow network-inbound (local ip "localhost:${p}"))`)
  return wrapped.replace(rules[0], () => [rules[0], ...open].join('\n'))
}

export async function startBroker({ socketPath, idleMs = 30 * 60_000, askTimeoutMs, denyTtlMs, onExit = () => {}, log = () => {} }) {
  if (Buffer.byteLength(socketPath) > 103) throw new Error('socket path is longer than macOS allows (103 bytes)')
  const dir = statSync(dirname(socketPath))
  if (dir.uid !== process.getuid() || (dir.mode & 0o077)) throw new Error(`${dirname(socketPath)} must be owned by you with mode 0700`)

  let client = null, net = buildNet({ mode: 'off' }), idleTimer, closing = null, seen = 0
  const startedAt = Date.now()
  const send = msg => {
    if (!client || client.destroyed) return false
    client.write(JSON.stringify(msg) + '\n')
    return true
  }
  const asks = new Asks({ emit: send, timeoutMs: askTimeoutMs, denyTtlMs })

  const decide = async (host, port) => {
    const asked = net
    const verdict = judge(asked, host, port)
    if (verdict !== 'ask') return verdict
    const answer = await asks.ask(host, port)
    // The answer was given under an older policy: a refusal added meanwhile still wins.
    if (answer === true && net !== asked && judge(net, host, port).allow === false) return deny('the network policy changed; retry')
    return answer
  }
  const onAsk = async ({ host, port }) => {
    const answer = await decide(host, port)
    // What came in through this connection may be read by the model: Hermes marks the chat for it.
    if (answer === true) send({ event: 'connected', host, port: port ?? null })
    return answer
  }

  const config = () => ({ network: net.network, filesystem: buildFs() })
  await srt.initialize(config(), onAsk, false) // without its log monitor: see refusals.mjs
  if (srt.askCallbackDenyReason !== true) throw new Error('this srt release would read a denial as an allow')

  const store = srt.getSandboxViolationStore()
  seen = store.getTotalCount()
  store.subscribe(all => {
    const fresh = Math.min(store.getTotalCount() - seen, all.length)
    seen = store.getTotalCount()
    for (const v of fresh > 0 ? all.slice(-fresh) : []) {
      const id = v.encodedCommand ? Buffer.from(v.encodedCommand, 'base64').toString('utf8') : null
      send({ event: 'violation', cmd_id: id && CMD_ID.test(id) ? id : null, line: v.line })
    }
  })

  let unwatch = () => {}
  try {
    const probe = await srt.wrapWithSandbox('true', '/bin/bash', { filesystem: buildFs() }, undefined, { commandId: 'probe', commandText: 'true' })
    unwatch = await watchRefusals(tagSuffix(probe), (line, encodedCommand) => store.addViolation({ line, encodedCommand, timestamp: new Date() }), log)
  } catch (e) { log(e.message) } // commands are as closed as ever, only not told why

  const ops = {
    async wrap({ cmd_id, command, shell = '/bin/bash', fs, local_ports = [], listen_ports = [], mac_open = [] }) {
      if (typeof cmd_id !== 'string' || !CMD_ID.test(cmd_id)) throw new Error('cmd_id must match [A-Za-z0-9_.-]{1,64}')
      if (typeof command !== 'string' || !command) throw new Error('command must be a non-empty string')
      if (!SHELLS.includes(shell)) throw new Error(`shell must be one of ${SHELLS.join(', ')}`)
      const wrapped = await srt.wrapWithSandbox(command, shell, { filesystem: buildFs(fs) }, undefined, { commandId: cmd_id, commandText: command })
      const closed = hideOthers(openPorts(wrapped, local_ports, listen_ports))
      return { wrapped: lockFolders(hideMac(closed, mac_open), fs) }
    },
    set_net(req) {
      const next = buildNet(req)
      const prev = net
      net = next
      try { srt.updateConfig(config()) } catch (e) { net = prev; throw e }
      asks.policyChanged(q => judge(next, q.host, q.port))
      return { mode: net.mode }
    },
    ask_reply(req) { return { known: asks.reply(req) } },
    status: () => ({ protocol: PROTOCOL, pid: process.pid, uptime_s: Math.round((Date.now() - startedAt) / 1000),
      net: { mode: net.mode, allow: net.allow, deny: net.deny }, pending_asks: asks.size }),
    shutdown() { setImmediate(close, 'shutdown'); return {} },
  }

  async function handle(line) {
    touch()
    let req
    try { req = JSON.parse(line) } catch { send({ error: 'invalid JSON' }); return }
    const id = req?.id ?? null
    try {
      if (!Object.hasOwn(ops, req?.op)) throw new Error(`unknown op ${JSON.stringify(req?.op)}`)
      send({ id, ok: true, ...(await ops[req.op](req)) })
    } catch (e) { send({ id, ok: false, error: e instanceof Error ? e.message : String(e) }) }
  }

  const server = createServer(sock => {
    if (client && !client.destroyed) { sock.end(JSON.stringify({ error: 'another client is connected' }) + '\n'); return }
    client = sock
    touch()
    sock.setEncoding('utf8')
    let buf = '', queue = Promise.resolve()
    sock.on('data', chunk => {
      buf += chunk
      let nl
      while ((nl = buf.indexOf('\n')) >= 0) {
        const line = buf.slice(0, nl); buf = buf.slice(nl + 1)
        if (line.trim()) queue = queue.then(() => handle(line)) // in order: a wrap never overtakes a set_net before it
      }
      if (buf.length > MAX_LINE) sock.destroy()
    })
    sock.on('error', () => {})
    sock.on('close', () => { if (client === sock) { client = null; asks.denyAll('Hermes disconnected') } })
    send({ event: 'hello', protocol: PROTOCOL, pid: process.pid })
  })

  function touch() {
    clearTimeout(idleTimer)
    if (!closing) idleTimer = setTimeout(close, idleMs, 'idle')
  }
  function close(why) {
    closing ??= (async () => {
      log(`closing: ${why}`)
      clearTimeout(idleTimer)
      asks.denyAll('the sandbox broker is stopping')
      unwatch()
      send({ event: 'bye', why })
      client?.end(); server.close()
      rmSync(socketPath, { force: true })
      try { rmdirSync(dirname(socketPath)) } catch { /* not empty, or already gone */ }
      await srt.reset().catch(e => log(`reset failed: ${e}`)) // closes the proxies: running commands lose their network
      onExit(why)
    })()
    return closing
  }

  try { if (lstatSync(socketPath).isSocket()) rmSync(socketPath) } catch (e) { if (e.code !== 'ENOENT') throw e }
  await new Promise((res, rej) => server.once('error', rej).listen(socketPath, res))
  chmodSync(socketPath, 0o600)
  touch()
  return { close }
}
