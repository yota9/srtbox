import assert from 'node:assert/strict'
import { homedir, networkInterfaces } from 'node:os'
import { test } from 'node:test'
import { Asks } from '../src/asks.mjs'
import { buildFs, lockFolders } from '../src/fspolicy.mjs'
import { buildNet, classifyHost, matchesPattern } from '../src/netpolicy.mjs'
import { parser, tagSuffix } from '../src/refusals.mjs'

test('every spelling of this machine is local', () => {
  for (const h of ['127.0.0.1', '127.1', '2130706433', '0x7f000001', '0177.0.0.1', '0.0.0.0', '0', 'localhost', 'LOCALHOST.', 'a.localhost',
    '::1', '[::1]', '::', '::ffff:127.0.0.1', '::ffff:7f00:1', '64:ff9b::7f00:1', '169.254.169.254', '2852039166', 'fe80::1%en0']) assert.equal(classifyHost(h), 'local', h)
  for (const i of Object.values(networkInterfaces()).flat()) assert.equal(classifyHost(i.address), 'local', i.address)
})
test('private, public and malformed hosts', () => {
  for (const h of ['10.1.2.3', '172.16.9.9', '100.64.0.9', 'fd12::9', '::ffff:10.1.2.3']) assert.equal(classifyHost(h), 'private', h)
  for (const h of ['github.com', '1.1.1.1', '2606:4700::1111', 'localhost.example.com']) assert.equal(classifyHost(h), 'public', h)
  for (const h of ['', null, 'a b', 'a/b@']) assert.notEqual(classifyHost(h), 'public', String(h))
})
test('patterns', () => {
  assert.ok(matchesPattern('API.github.com', 443, '*.github.com')); assert.ok(!matchesPattern('github.com', 443, '*.github.com'))
  assert.ok(!matchesPattern('evilgithub.com', 443, '*.github.com')); assert.ok(matchesPattern('x.com', 22, '*:22')); assert.ok(!matchesPattern('x.com', 443, 'x.com:22'))
})
test('bad network requests are refused', () => {
  for (const bad of [{}, { mode: 'open' }, { mode: 'whitelist', allow: ['*'] }, { mode: 'whitelist', allow: 'github.com' }, { mode: 'whitelist', allow: ['https://x.com'] },
    { mode: 'whitelist', allow: ['127.0.0.1:9119'] }, { mode: 'manual', allow: ['localhost'] }, { mode: 'manual', allow: ['*.localhost'] }, { mode: 'manual', allow: ['[::1]:80'] }]) assert.throws(() => buildNet(bad), JSON.stringify(bad))
})

const mk = (o = {}) => { const sent = []; let t = 0; const a = new Asks({ emit: m => (sent.push(m), true), timeoutMs: 50, denyTtlMs: 1000, now: () => t, ...o }); return { a, sent, tick: ms => { t += ms } } }
test('retries share one question; ttl remembers the answer', async () => {
  const { a, sent, tick } = mk()
  const ps = [a.ask('pypi.org', 443), a.ask('PyPI.org', 443), a.ask('pypi.org', 443)]
  assert.equal(sent.length, 1)
  a.reply({ ask_id: sent[0].ask_id, allow: true, ttl: 60 })
  assert.deepEqual(await Promise.all(ps), [true, true, true])
  assert.equal(await a.ask('pypi.org', 443), true); assert.equal(sent.length, 1)
  tick(61_000); const p = a.ask('pypi.org', 443); assert.equal(sent.length, 2); a.denyAll('x'); await p
})
test('silence, truthy junk and a missing client all deny', async () => {
  const { a, sent } = mk()
  assert.equal((await a.ask('a.com', 443)).allow, false); assert.equal(sent.at(-1).event, 'ask_closed')
  for (const [i, junk] of ['true', 1, {}, undefined].entries()) { const p = a.ask(`j${i}.com`, 1); a.reply({ ask_id: sent.at(-1).ask_id, allow: junk }); assert.equal((await p).allow, false) }
  assert.equal((await mk({ emit: () => false }).a.ask('a.com', 443)).allow, false)
  assert.equal(a.reply({ ask_id: 'ask-999', allow: true }), false)
})
test('a policy change closes only the questions it decides', async () => {
  const { a, sent } = mk({ timeoutMs: 5000 }); const x = a.ask('x.com', 1), y = a.ask('y.com', 1)
  a.policyChanged(q => q.host === 'x.com' ? { allow: false, reason: 'denied now' } : 'ask')
  assert.equal((await x).reason, 'denied now'); assert.equal(a.size, 1)
  a.reply({ ask_id: sent[1].ask_id, allow: true }); assert.equal(await y, true)
})

test('file policy', () => {
  const p = buildFs({ allowWrite: ['/private/tmp/ws'], scratch: ['/private/tmp/scr'] })
  assert.equal(p.denyRead[0].path, homedir())
  assert.ok(p.denyWrite.includes('/private/tmp/ws/**/.git/hooks/**')); assert.ok(!JSON.stringify(p.denyWrite).includes('/scr'))
  for (const bad of [{ allowWrite: ['/'] }, { allowRead: ['~'] }, { allowRead: ['/Users'] }, { allowRead: ['/users'] }, { allowRead: [homedir().replace('/Users/', '/users/')] }, { allowWrite: [homedir().toUpperCase()] }, { scratch: ['~/'] }, { allowWrite: ['~/x/../'] }, { allowWrite: ['rel'] }, { allowWrite: '/tmp/x' },
    { allowWrite: ['/tmp/a*'] }, { allowWrite: ['/tmp/r/.git/hooks'] }, { allowWrite: ['/tmp/r/.GIT/hooks'] }, { allowwrite: [] }, [] ]) assert.throws(() => buildFs(bad), JSON.stringify(bad))
})

test('a file granted alone: the temporary file Hermes writes beside it, and only for writing', () => {
  const beside = '/private/etc/.hermes-tmp.*', has = fs => [fs.allowRead, fs.allowWrite].map(l => l.includes(beside))
  assert.deepEqual(has(buildFs({ allowWrite: ['/private/etc/hosts'] })), [true, true])
  assert.ok(!JSON.stringify(buildFs({ allowWrite: ['/private/etc/hosts'], guard: ['AGENTS.md'] }).denyWrite).includes('hosts'), 'the file can be replaced')
  assert.deepEqual(has(buildFs({ allowRead: ['/private/etc/hosts'] })), [false, false])
  assert.ok(!JSON.stringify(buildFs({ allowWrite: ['/opt/homebrew', '/private/tmp/none.txt'] })).includes('hermes-tmp'), 'a folder needs none')
})

test('a read-only folder keeps its lock around what is writable inside it', () => {
  const [top, sub, file] = ['/private/etc', "/private/etc/it's", '/private/etc/hosts'], message = '(with message "TAG")'
  const profile = `x '(version 1)\n; File write\n(allow file-write*\n  (subpath "/private/etc")\n  ${message})\n(deny file-write*\n  (literal "/z")\n  ${message})' /bin/bash -c 'y'`
  assert.ok(!lockFolders(profile, { allowWrite: [top], locked: [sub] }).includes('require-all'), 'nothing writable inside: srt closes it')
  assert.ok(buildFs({ allowWrite: [top], locked: [sub] }).denyWrite.some(d => d.path === sub && d.literal))
  const fs = { allowWrite: ['/private', file, `${sub}/w`], locked: [top, sub] }
  assert.ok(!buildFs(fs).denyWrite.some(d => [top, sub].includes(d.path)), 'srt would close what is inside as well')
  const out = lockFolders(profile, fs)
  assert.ok(out.includes('(require-all (subpath "/private/etc")\n    (require-not (subpath "/private/etc/hosts"))\n    (require-not (regex "^/private/etc/\\\\.hermes-tmp\\\\.[^/]*$"))'), out)
  assert.ok(out.includes(`(require-all (subpath "/private/etc/it'"'"'s")`))
  assert.ok(out.indexOf('(allow file-write*') < out.indexOf('(require-all') && out.lastIndexOf('(require-all') < out.indexOf('(literal "/z")'), 'after what srt allows, before what it denies')
  for (const other of [profile.replace('; File write', '; Write'), profile.replace('(deny file-write*', '(deny x'), '']) assert.throws(() => lockFolders(other, fs), /differently/)
})

test('a .git, the folders around it and what leads to protected names stay in place', () => {
  const top = '/private/etc', message = '(with message "TAG")'
  const profile = `x '(version 1)\n; File write\n(allow file-write*\n  (subpath "/private/etc")\n  ${message})\n(deny file-write*\n  (literal "/z")\n  ${message})' /bin/bash -c 'y'`
  assert.equal(lockFolders(profile, { allowRead: [top], scratch: ['/private/var'] }), profile, 'nothing to protect in what is only read, or in the temp folder')
  assert.equal(lockFolders(profile, { allowWrite: ['/private/etc/hosts'] }), profile, 'a single file holds no repository')
  const out = lockFolders(profile, { allowWrite: [top], repos: [`${top}/a/r`, top, '/private/var/x'], guard: ['.github/workflows', 'AGENTS.md'] })
  const has = (name, yes = true) => assert.equal(out.includes(`(regex "^/private/etc/(.*/)?${name}$")`), yes, name)
  has('\\\\.git'); has('\\\\.claude'); has('\\\\.github'); has('AGENTS\\\\.md', false)
  assert.ok(out.includes('(literal "/private/etc/a/r")') && !out.includes('(literal "/private/var/x")'), 'only folders inside a writable one')
  const deny = buildFs({ allowWrite: [top] }).denyWrite
  for (const name of ['.git/commondir', '**/.git/commondir', '**/.git/**/commondir']) assert.ok(deny.includes(`${top}/${name}`), name)
  for (const p of ['/r/.git/commondir', '/r/.git/modules/a/hooks', '/r/.git/modules/a/config', '/r/.git/worktrees/w/config.worktree']) assert.throws(() => buildFs({ allowWrite: [p] }), /protected location/, p)
  const own = buildFs({ allowWrite: ['/r/.git'] }).denyWrite
  for (const name of ['config', 'hooks', 'commondir']) assert.ok(own.some(d => d.path === `/r/.git/${name}`) && own.includes(`/r/.git/**/${name}`), 'a .git opened by itself')
})

test('guarded names: closed under every writable folder, nothing that leads out', () => {
  const fs = buildFs({ allowWrite: ['/opt/homebrew'], guard: ['AGENTS.md', '.github/workflows'] })
  for (const p of ['/opt/homebrew/**/AGENTS.md', '/opt/homebrew/**/.github/workflows/**']) assert.ok(fs.denyWrite.includes(p), p)
  assert.ok(fs.denyWrite.some(d => d.path === '/opt/homebrew/AGENTS.md' && d.literal))
  for (const bad of [['../x'], ['/abs'], ['a/../b'], ['.'], ['..'], [1], 'AGENTS.md', ['a b']]) assert.throws(() => buildFs({ guard: bad }), JSON.stringify(bad))
})

test('home network: only the modes where the agent picks the name close it for names', () => {
  const closed = mode => (buildNet({ mode }).network.deniedResolvedAddresses ?? []).includes('192.168.0.0/16')
  assert.deepEqual(['all', 'blacklist', 'manual', 'whitelist'].map(closed), [true, true, true, false])
})
test('every refusal in the system log is reported, however the output is cut', () => {
  const entry = (what, id) => `2026-12-25 00:04:37.846 E  kernel[0:1e73c16] (Sandbox) Sandbox: cat(38) deny(1) ${what}\nCMD64_${id}_END__x_SBX\n`
  const text = 'Filtering the log data using "x"\nTimestamp  Ty Process[PID:TID]\n' + entry('file-read-data /a', 'YQ==') + entry('mach-lookup com.apple.analyticsd', 'YQ==') + entry('network-bind local:*:5000', 'Yg==')
  for (const size of [1, 7, 100, text.length]) {
    const seen = [], feed = parser((line, id) => seen.push([line, id]))
    for (let i = 0; i < text.length; i += size) feed(text.slice(i, i + size))
    assert.deepEqual(seen, [['cat(38) deny(1) file-read-data /a', 'YQ=='], ['cat(38) deny(1) network-bind local:*:5000', 'Yg==']], `pieces of ${size}`)
  }
  assert.equal(tagSuffix('(with message "CMD64_cHJvYmU=_END__abc123_SBX")'), '__abc123_SBX'); assert.throws(() => tagSuffix('(deny default)'))
})
