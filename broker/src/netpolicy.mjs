// Network modes → srt config, plus the checks srt leaves to the embedder.
import { BlockList, isIP } from 'node:net'
import { networkInterfaces } from 'node:os'
import { NetworkConfigSchema } from '@anthropic-ai/sandbox-runtime'

export const MODES = ['off', 'all', 'blacklist', 'whitelist', 'manual']

// srt refuses hostnames that RESOLVE to loopback or link-local, but a literal address reaches the ask
// callback, so "all" would otherwise open the Hermes gateway on 127.0.0.1.
const LOCAL = [['127.0.0.0', 8, 'ipv4'], ['0.0.0.0', 8, 'ipv4'], ['169.254.0.0', 16, 'ipv4'], ['224.0.0.0', 4, 'ipv4'],
  ['255.255.255.255', 32, 'ipv4'], ['100.100.100.200', 32, 'ipv4'], ['168.63.129.16', 32, 'ipv4'], ['192.0.0.192', 32, 'ipv4'],
  ['::', 127, 'ipv6'], ['fe80::', 10, 'ipv6'], ['ff00::', 8, 'ipv6']]
const PRIVATE = [['10.0.0.0', 8, 'ipv4'], ['172.16.0.0', 12, 'ipv4'], ['192.168.0.0', 16, 'ipv4'], ['100.64.0.0', 10, 'ipv4'], ['fc00::', 7, 'ipv6']]
const PRIVATE_CIDRS = PRIVATE.map(([a, p]) => `${a}/${p}`)

const listOf = ranges => { const b = new BlockList(); for (const r of ranges) b.addSubnet(...r); return b }
const localList = listOf(LOCAL), privateList = listOf(PRIVATE)

/** The host as the resolver would read it: `127.1`, `0x7f000001`, `[::1]` and `LOCALHOST.` included. Null if malformed. */
export function canonicalHost(host) {
  if (typeof host !== 'string' || !host || /[\s/\\@?#\x00-\x1f]/.test(host)) return null
  const bare = host.replace(/^\[|\]$/g, '')
  try {
    const h = new URL(`http://${bare.includes(':') ? `[${bare.replace(/%.*$/, '')}]` : bare}/`).hostname
    return h.replace(/^\[|\]$/g, '').replace(/\.$/, '').toLowerCase() || null
  } catch { return null }
}

/** 'local' (this machine, link-local, metadata), 'private' (LAN), 'public', or 'invalid'. */
export function classifyHost(host) {
  const h = canonicalHost(host)
  if (!h) return 'invalid'
  if (h === 'localhost' || h.endsWith('.localhost')) return 'local'
  const v = isIP(h)
  if (!v) return 'public'
  let addr = h, family = v === 6 ? 'ipv6' : 'ipv4'
  const mapped = /^::(?:ffff:(?:0:)?)?([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h) ?? /^64:ff9b::([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(h)
  if (mapped) {
    const n = [parseInt(mapped[1], 16), parseInt(mapped[2], 16)]
    addr = [n[0] >> 8, n[0] & 255, n[1] >> 8, n[1] & 255].join('.'); family = 'ipv4'
  }
  if (localList.check(addr, family) || localList.check(h, v === 6 ? 'ipv6' : 'ipv4')) return 'local'
  const own = Object.values(networkInterfaces()).flat().some(i => canonicalHost(i.address) === addr)
  if (own) return 'local'
  return privateList.check(addr, family) ? 'private' : 'public'
}

function splitPort(pattern) {
  const m = /^(\[[^\]]+\]|[^:]+):(\d+|\*)$/.exec(pattern)
  return m ? { host: m[1], port: m[2] } : { host: pattern, port: null }
}

/** Used only to re-check a pending ask against a deny list that arrived while it waited. */
export function matchesPattern(host, port, pattern) {
  const p = splitPort(pattern)
  if (p.port && p.port !== '*' && Number(p.port) !== Number(port)) return false
  if (p.host === '*') return true
  const h = canonicalHost(host)
  if (p.host.startsWith('*.')) { const base = canonicalHost(p.host.slice(2)); return !!h && !!base && h.endsWith(`.${base}`) }
  return !!h && h === canonicalHost(p.host)
}

const strings = (v, name) => {
  if (v === undefined) return []
  if (!Array.isArray(v) || v.some(x => typeof x !== 'string')) throw new Error(`${name} must be a list of strings`)
  return [...new Set(v)]
}

/** Validates a set_net request and returns {mode, allow, deny, network}. Throws without side effects. */
export function buildNet({ mode, allow, deny } = {}) {
  if (!MODES.includes(mode)) throw new Error(`unknown network mode ${JSON.stringify(mode)}`)
  allow = strings(allow, 'allow'); deny = strings(deny, 'deny')
  for (const a of allow) {
    if (classifyHost(splitPort(a).host.replace(/^\*\./, '')) === 'local') throw new Error(`${a} points at this machine and cannot be allowed`)
  }
  // Devices on the home network stay closed in the open modes too, unless they are listed by address; srt lets a listed
  // address past its check of what a name resolves to only when the address is in its own list.
  const devices = allow.filter(a => classifyHost(splitPort(a).host) === 'private')
  // Every other site is decided by judge() in the ask callback, which srt calls for each connection it has no rule for:
  // so the broker hears of every connection to the internet (see the `connected` event).
  const network = {
    off: { allowedDomains: [], deniedDomains: [], strictAllowlist: true },
    all: { allowedDomains: devices, deniedDomains: [], deniedResolvedAddresses: PRIVATE_CIDRS },
    blacklist: { allowedDomains: devices, deniedDomains: deny, deniedResolvedAddresses: PRIVATE_CIDRS },
    // The user typed every name here; an intranet name is a fair thing to list.
    whitelist: { allowedDomains: devices, deniedDomains: deny },
    // Here the agent picks the name and the user only says yes: a name that resolves into the home network stays closed.
    manual: { allowedDomains: devices, deniedDomains: deny, deniedResolvedAddresses: PRIVATE_CIDRS },
  }[mode]
  // The lists are checked the way srt checks its own, though only some of them go to srt.
  const parsed = [network, { allowedDomains: allow, deniedDomains: deny }].map(n => NetworkConfigSchema.safeParse(n)).find(p => !p.success) ?? { success: true }
  if (!parsed.success) {
    throw new Error(`invalid network list: ${parsed.error.issues.map(i => `${i.path.join('.')}: ${i.message}`).join('; ')}`)
  }
  return { mode, allow, deny, network }
}

/** What the policy says about one destination: true, {allow: false, reason}, or 'ask' a human. */
export function judge(net, host, port) {
  const no = reason => ({ allow: false, reason })
  const kind = classifyHost(host)
  if (kind === 'invalid') return no('malformed host')
  if (kind === 'local') return no('a port on this machine is reached directly, once the user has opened it')
  if (net.mode === 'off') return no('network is off for this chat')
  if (net.mode !== 'all' && net.deny.some(d => matchesPattern(host, port, d))) return no('host is on the deny list')
  if (net.allow.some(a => matchesPattern(host, port, a))) return true
  if (net.mode === 'whitelist') return no('host is not on the allow list')
  return net.mode === 'manual' || kind === 'private' ? 'ask' : true
}
